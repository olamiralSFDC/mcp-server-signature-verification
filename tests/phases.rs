// Integration tests for the previously-unproven policy capabilities, on a real Flex gateway:
//   * OUTBOUND / response phase (verifyResponse) — the upstream MCP server signs its RESPONSE and
//     the gateway verifies it. This is the core #34 "is the server who it says it is" case and was
//     untested end-to-end (every other suite uses verifyRequest).
//   * OBSERVE mode — a bad/absent signature is logged but ALLOWED through (rollout/soak).
//   * AUTO mechanism — prefers RFC 9421 when its fields are present, else the JWS header.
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

const TRUSTED_PUB: &str = include_str!("keys/trusted-ec-public.pem");
const TRUSTED_PRIV: &str = include_str!("keys/trusted-ec-private-pkcs8.pem");
const VALID_JWS: &str = include_str!("fixtures/valid.jws");
const CONTENT_TYPE: &str = "application/json";
const CREATED: i64 = 1_700_000_000;

// REQUEST-phase covered set (@method + content-type).
fn sig_input_value() -> String {
    format!(
        r#"sig1=("@method" "content-type");created={CREATED};keyid="pub-key-1";alg="ecdsa-p256-sha256""#
    )
}
fn sig_base(method: &str) -> String {
    let after = sig_input_value().strip_prefix("sig1=").unwrap().to_string();
    format!(
        "\"@method\": {method}\n\"content-type\": {CONTENT_TYPE}\n\"@signature-params\": {after}"
    )
}
fn signature_value(method: &str) -> String {
    let sk = SigningKey::from_pkcs8_pem(TRUSTED_PRIV).unwrap();
    let sig: Signature = sk.sign(sig_base(method).as_bytes());
    format!("sig1=:{}:", B64.encode(sig.to_bytes()))
}

// RESPONSE-phase covered set: @status (the only request-target-free component available when the
// signed party is the upstream server). The policy reconstructs the base from the response status.
fn resp_sig_input() -> String {
    format!(r#"sig1=("@status");created={CREATED};keyid="pub-key-1";alg="ecdsa-p256-sha256""#)
}
fn resp_signature(status: u16) -> String {
    let after = resp_sig_input().strip_prefix("sig1=").unwrap().to_string();
    let base = format!("\"@status\": {status}\n\"@signature-params\": {after}");
    let sk = SigningKey::from_pkcs8_pem(TRUSTED_PRIV).unwrap();
    let sig: Signature = sk.sign(base.as_bytes());
    format!("sig1=:{}:", B64.encode(sig.to_bytes()))
}

/// Generic harness: apply `cfg`, and have the backend return `resp_headers` on its 200 response.
async fn harness(
    port: Port,
    name: &str,
    cfg: serde_json::Value,
    resp_headers: Vec<(&'static str, String)>,
) -> anyhow::Result<(TestComposite, String)> {
    let backend_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();
    let api_config = ApiConfig::builder()
        .name(name)
        .upstream(&backend_config)
        .path("/mcp/")
        .port(port)
        .policies([PolicyConfig::builder()
            .name(POLICY_NAME)
            .configuration(cfg)
            .build()])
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
    let url = flex.external_url(port).unwrap();
    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    mock.mock_async(move |when, then| {
        when.path_contains("/mcp");
        let mut t = then.status(200).body("upstream-ok");
        for (k, v) in &resp_headers {
            t = t.header(*k, v);
        }
    })
    .await;
    Ok((composite, url))
}

fn pub_cfg(extra: serde_json::Value) -> serde_json::Value {
    let mut base = serde_json::json!({
        "allowedAlgorithms": ["ecdsa-p256-sha256", "ES256"],
        "enforcement": "enforce",
        "rejectStatusCode": 403,
        "trustedPublishers": [{
            "name": "acme-publisher", "kid": "pub-key-1", "alg": "ecdsa-p256-sha256", "publicKeyPem": TRUSTED_PUB
        }]
    });
    let obj = base.as_object_mut().unwrap();
    for (k, v) in extra.as_object().unwrap() {
        obj.insert(k.clone(), v.clone());
    }
    base
}

// ---- OUTBOUND / response phase ----

#[pdk_test]
async fn outbound_valid_server_signature_passes() -> anyhow::Result<()> {
    // Upstream signs its RESPONSE (@method of the original request is GET); gateway verifies it.
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "rfc9421", "verifyRequest": false, "verifyResponse": true
    }));
    let (_c, url) = harness(
        8085,
        "outboundOk",
        cfg,
        vec![
            ("signature-input", resp_sig_input()),
            ("signature", resp_signature(200)),
        ],
    )
    .await?;
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "a validly-signed upstream response must pass to the client"
    );
    Ok(())
}

#[pdk_test]
async fn outbound_absent_server_signature_is_rejected() -> anyhow::Result<()> {
    // Upstream returns NO signature on the response phase -> gateway must reject (fail closed).
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "rfc9421", "verifyRequest": false, "verifyResponse": true
    }));
    let (_c, url) = harness(8086, "outboundAbsent", cfg, vec![]).await?;
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "an unsigned upstream response must be rejected"
    );
    Ok(())
}

// ---- OBSERVE mode ----

#[pdk_test]
async fn observe_mode_allows_unsigned_request() -> anyhow::Result<()> {
    // No signature presented, but enforcement=observe -> logged + allowed through (202 upstream).
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "rfc9421", "verifyRequest": true, "verifyResponse": false, "enforcement": "observe"
    }));
    let (_c, url) = harness(8087, "observeMode", cfg, vec![]).await?;
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "observe mode must ALLOW an unsigned request through"
    );
    Ok(())
}

// ---- AUTO mechanism ----

#[pdk_test]
async fn auto_prefers_rfc9421_when_present() -> anyhow::Result<()> {
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "auto", "verifyRequest": true, "verifyResponse": false
    }));
    let (_c, url) = harness(8088, "autoRfc9421", cfg, vec![]).await?;
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .header("content-type", CONTENT_TYPE)
        .header("signature-input", sig_input_value())
        .header("signature", signature_value("GET"))
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "auto must verify a present RFC 9421 signature"
    );
    Ok(())
}

#[pdk_test]
async fn auto_falls_back_to_jws_header() -> anyhow::Result<()> {
    // No 9421 fields, but a JWS header is present -> auto falls back to JWS and verifies it.
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "auto", "verifyRequest": true, "verifyResponse": false,
        "signatureHeader": "X-MCP-Server-Signature", "requiredPublisherClaim": "publisher"
    }));
    let (_c, url) = harness(8089, "autoJws", cfg, vec![]).await?;
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .header("X-MCP-Server-Signature", VALID_JWS.trim())
        .send()
        .await?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "auto must fall back to the JWS header when no 9421 fields"
    );
    Ok(())
}
