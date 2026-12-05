// MCP-flow integration test — proves the signature policy verifies RFC 9421 signatures on REAL
// MCP JSON-RPC traffic (not just bare HTTP), and that a valid signature lets the MCP tools/call
// reach the MCP server while an absent one is blocked before the backend.
//
// The mock backend behaves like an MCP server: it answers JSON-RPC `tools/call` with a proper
// `result` envelope. The policy sits in front, verifying the server-signature the caller presents
// (RFC 9421 over @method + content-type). This is the #34 shape: an MCP endpoint where every call
// must carry a trusted-publisher signature.
//
// NOTE on MCP Support: the built-in "MCP Support" policy makes Flex parse MCP semantics
// (tools/list filtering etc.). It composes BEFORE this policy in the chain and is orthogonal — our
// policy verifies the signature on the HTTP message regardless of MCP framing. This test proves our
// half (signature gate on MCP JSON-RPC); MCP Support is a connected-gateway built-in exercised in
// the deploy runbook, not reproducible as an offline WASM here.
//
// Requires Docker. Run with: make test

mod common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use httpmock::MockServer;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;

use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

const FLEX_PORT: Port = 8084;
const TRUSTED_PUB: &str = include_str!("keys/trusted-ec-public.pem");
const TRUSTED_PRIV: &str = include_str!("keys/trusted-ec-private-pkcs8.pem");
const CONTENT_TYPE: &str = "application/json";
const CREATED: i64 = 1_700_000_000;

/// A real MCP JSON-RPC tools/call request body.
const MCP_TOOLS_CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item","arguments":{"id":"1"}}}"#;

fn sig_input_value() -> String {
    format!(
        r#"sig1=("@method" "content-type");created={CREATED};keyid="pub-key-1";alg="ecdsa-p256-sha256""#
    )
}

/// Signature base for a POST with our covered set (mirrors the policy's reconstruction).
fn signature_base_post() -> String {
    let after = sig_input_value().strip_prefix("sig1=").unwrap().to_string();
    format!("\"@method\": POST\n\"content-type\": {CONTENT_TYPE}\n\"@signature-params\": {after}")
}

fn signature_value(priv_pem: &str) -> String {
    let sk = SigningKey::from_pkcs8_pem(priv_pem).expect("load EC priv");
    let sig: Signature = sk.sign(signature_base_post().as_bytes());
    format!("sig1=:{}:", B64.encode(sig.to_bytes()))
}

fn policy_config() -> PolicyConfig {
    PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(serde_json::json!({
            "mechanism": "rfc9421",
            "verifyRequest": true,
            "verifyResponse": false,
            "allowedAlgorithms": ["ecdsa-p256-sha256"],
            "enforcement": "enforce",
            "rejectStatusCode": 403,
            "trustedPublishers": [{
                "name": "acme-publisher", "kid": "pub-key-1",
                "alg": "ecdsa-p256-sha256", "publicKeyPem": TRUSTED_PUB
            }]
        }))
        .build()
}

async fn harness() -> anyhow::Result<(TestComposite, String)> {
    let backend_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();
    let api_config = ApiConfig::builder()
        .name("mcpFlowApi")
        .upstream(&backend_config)
        .path("/mcp/")
        .port(FLEX_PORT)
        .policies([policy_config()])
        .build();
    let flex_config = FlexConfig::builder()
        .version("1.13.0")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();
    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(backend_config)
        .build()
        .await?;
    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();

    // MCP-server mock: answer tools/call with a proper JSON-RPC result envelope.
    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    mock.mock_async(|when, then| {
        when.path_contains("/mcp").body_contains("tools/call");
        then.status(200)
            .header("content-type", "application/json")
            .body(r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"item-1"}]}}"#);
    })
    .await;
    Ok((composite, flex_url))
}

#[pdk_test]
async fn mcp_tools_call_with_valid_signature_reaches_server() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{url}/mcp/"))
        .header("content-type", CONTENT_TYPE)
        .header("accept", "application/json, text/event-stream")
        .header("signature-input", sig_input_value())
        .header("signature", signature_value(TRUSTED_PRIV))
        .body(MCP_TOOLS_CALL)
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "signed MCP tools/call must reach the MCP server"
    );
    let body = resp.text().await?;
    assert!(
        body.contains("\"result\"") && body.contains("item-1"),
        "the MCP server's JSON-RPC result must be returned, got: {body}"
    );
    Ok(())
}

#[pdk_test]
async fn mcp_tools_call_without_signature_is_blocked() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{url}/mcp/"))
        .header("content-type", CONTENT_TYPE)
        .header("accept", "application/json, text/event-stream")
        .body(MCP_TOOLS_CALL)
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "unsigned MCP tools/call must be blocked before the server"
    );
    let body = resp.text().await?;
    assert!(
        body.contains("mcp_server_signature_verification_failed"),
        "block must come from the signature policy, got: {body}"
    );
    Ok(())
}
