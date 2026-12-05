// Mode B integration tests — run the policy inside a real local Flex gateway (Docker) with a
// trusted publisher whose key comes from a JWKS ENDPOINT (not a pinned PEM). The policy fetches
// the JWKS over HTTP, selects the key by kid, converts JWK->PEM, and verifies the presented JWS
// end-to-end.
//
// NOTE: the pdk-test harness allows only ONE HttpMock per test, so a single mock backend plays
// BOTH roles: it serves the JWKS document (the policy's outbound call) AND the upstream MCP
// response. The policy's jwksUrl therefore points at the same `backend` host that is the API's
// configured upstream — which guarantees the outbound cluster is routable by Flex.
//
// Cases:
//   * jwks_valid_signature_passes     — key fetched from JWKS verifies a real JWS            -> 202
//   * jwks_untrusted_key_is_rejected  — JWKS serves a DIFFERENT key under the expected kid    -> 403
//   * jwks_rotated_kid_passes         — token minted under pub-key-2; JWKS publishes pub-key-2  -> 202
//   * jwks_not_found_fails_closed     — jwksUrl path 404s; fetch fails -> fail closed          -> 403
//
// Requires Docker. Run with: make test
// Fixtures: tests/fixtures/{valid,valid-rotated}.jws + tests/fixtures/jwks*.json (mint_fixtures).

mod common;

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

const FLEX_PORT: Port = 8082;

const VALID_JWS: &str = include_str!("fixtures/valid.jws");
const VALID_ROTATED_JWS: &str = include_str!("fixtures/valid-rotated.jws");
const JWKS: &str = include_str!("fixtures/jwks.json");
const JWKS_ROTATED: &str = include_str!("fixtures/jwks-rotated.json");
const JWKS_UNTRUSTED: &str = include_str!("fixtures/jwks-untrusted.json");

/// Policy config: trust publisher "acme-publisher" via a JWKS URL (Mode B). The URL authority is
/// `backend` — the same host as the API upstream — so the policy's outbound Service cluster
/// resolves to the single mock below. `jwks_url_path` is the path the policy will fetch.
fn policy_config(jwks_url_path: &str) -> PolicyConfig {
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
            "jwksCacheTtlSeconds": 3600,
            "trustedPublishers": [{
                "name": "acme-publisher",
                "jwksUrl": format!("http://backend{jwks_url_path}")
            }]
        }))
        .build()
}

/// Spin up Flex + a SINGLE mock backend that serves the JWKS at `served_jwks_path` (with
/// `jwks_body`) and the upstream MCP response at /mcp. The policy is pointed at
/// `policy_jwks_path` (equal to `served_jwks_path` for the happy paths; divergent for the 404
/// case). Returns the composite + external Flex URL.
async fn harness(
    policy_jwks_path: &str,
    served_jwks_path: &'static str,
    jwks_body: &'static str,
) -> anyhow::Result<(TestComposite, String)> {
    let backend_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let api_config = ApiConfig::builder()
        .name("mcpApiJwks")
        .upstream(&backend_config)
        .path("/mcp/")
        .port(FLEX_PORT)
        .policies([policy_config(policy_jwks_path)])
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

    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    // JWKS endpoint (the policy's outbound call).
    mock.mock_async(|when, then| {
        when.path(served_jwks_path);
        then.status(200)
            .header("content-type", "application/json")
            .body(jwks_body);
    })
    .await;
    // Upstream MCP response (only reached once the signature verifies).
    mock.mock_async(|when, then| {
        when.path_contains("/mcp");
        then.status(202).body("upstream-ok");
    })
    .await;

    Ok((composite, flex_url))
}

async fn get_with_sig(url: &str, jws: &str) -> anyhow::Result<u16> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{url}/mcp/"))
        .header("X-MCP-Server-Signature", jws.trim())
        .send()
        .await?;
    let status = resp.status().as_u16();
    let detail = resp
        .headers()
        .get("X-MCP-Sig-Detail")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = resp.text().await.unwrap_or_default();
    println!("[get_with_sig] status={status} detail={detail} body={body}");
    Ok(status)
}

#[pdk_test]
async fn jwks_valid_signature_passes() -> anyhow::Result<()> {
    let (_c, url) = harness("/jwks.json", "/jwks.json", JWKS).await?;
    let status = get_with_sig(&url, VALID_JWS).await?;
    assert_eq!(
        status, 202,
        "key fetched from JWKS must verify the JWS and reach upstream"
    );
    Ok(())
}

#[pdk_test]
async fn jwks_untrusted_key_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness("/jwks.json", "/jwks.json", JWKS_UNTRUSTED).await?;
    let status = get_with_sig(&url, VALID_JWS).await?;
    assert_eq!(
        status, 403,
        "a JWKS key that didn't sign the token must be rejected"
    );
    Ok(())
}

#[pdk_test]
async fn jwks_rotated_kid_passes() -> anyhow::Result<()> {
    let (_c, url) = harness("/jwks.json", "/jwks.json", JWKS_ROTATED).await?;
    let status = get_with_sig(&url, VALID_ROTATED_JWS).await?;
    assert_eq!(status, 202, "kid-based selection must pick the rotated key");
    Ok(())
}

#[pdk_test]
async fn jwks_not_found_fails_closed() -> anyhow::Result<()> {
    // Policy fetches /missing.json, but the mock only serves /jwks.json -> 404 -> fail closed.
    let (_c, url) = harness("/missing.json", "/jwks.json", JWKS).await?;
    let status = get_with_sig(&url, VALID_JWS).await?;
    assert_eq!(status, 403, "a not-found JWKS must fail closed");
    Ok(())
}
