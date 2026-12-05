// Integration tests — run the policy inside a real local Flex gateway (Docker) in front of a
// mock backend, and assert end-to-end HTTP behaviour: a valid trusted JWS passes; an absent or
// untrusted signature is rejected (403). Fixtures are real ES256-signed tokens (see
// examples/mint_fixtures.rs). Requires Docker. Run with: make test

mod common;

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

const FLEX_PORT: Port = 8081;

const TRUSTED_PUB: &str = include_str!("keys/trusted-ec-public.pem");
const VALID_JWS: &str = include_str!("fixtures/valid.jws");
const UNTRUSTED_JWS: &str = include_str!("fixtures/untrusted.jws");

/// Policy config used across the integration tests: trust publisher "acme-publisher" with the pinned
/// test public key; verify on the REQUEST phase; fail closed.
fn policy_config() -> PolicyConfig {
    PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(serde_json::json!({
            "mechanism": "jws",
            "verifyRequest": true,
            "verifyResponse": false,
            "signatureHeader": "X-MCP-Server-Signature",
            "allowedAlgorithms": ["ES256"],
            "requiredPublisherClaim": "publisher",
            "enforcement": "enforce",
            "rejectStatusCode": 403,
            "trustedPublishers": [{
                "name": "acme-publisher",
                "kid": "pub-key-1",
                "alg": "ES256",
                "publicKeyPem": TRUSTED_PUB
            }]
        }))
        .build()
}

/// Spin up Flex + mock backend with the policy applied; return the composite + external URL.
async fn harness() -> anyhow::Result<(TestComposite, String)> {
    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let api_config = ApiConfig::builder()
        .name("mcpApi")
        .upstream(&httpmock_config)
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
        .with_service(httpmock_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();

    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;
    mock_server
        .mock_async(|when, then| {
            when.path_contains("/mcp");
            then.status(202).body("upstream-ok");
        })
        .await;

    Ok((composite, flex_url))
}

#[pdk_test]
async fn valid_trusted_signature_passes() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{url}/mcp/"))
        .header("X-MCP-Server-Signature", VALID_JWS.trim())
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        202,
        "valid trusted JWS must reach the upstream"
    );
    Ok(())
}

#[pdk_test]
async fn absent_signature_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let resp = reqwest::get(format!("{url}/mcp/")).await?;
    assert_eq!(
        resp.status(),
        403,
        "missing signature must be rejected (fail closed)"
    );
    Ok(())
}

#[pdk_test]
async fn untrusted_signature_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{url}/mcp/"))
        .header("X-MCP-Server-Signature", UNTRUSTED_JWS.trim())
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        403,
        "signature from an untrusted key must be rejected"
    );
    Ok(())
}
