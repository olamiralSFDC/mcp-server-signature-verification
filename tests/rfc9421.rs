// RFC 9421 integration tests — run the policy inside a real local Flex gateway (Docker) with
// mechanism=rfc9421, and prove end-to-end that an HTTP Message Signature is verified against a
// trusted publisher's key: a valid signature reaches the upstream (202); an absent one and one
// from an untrusted key are rejected (403).
//
// The test builds the RFC 9421 signature base EXACTLY as the policy will reconstruct it (same
// covered components, same canonicalization) and signs it at request time with the trusted EC key
// — i.e. it behaves like a real 9421-capable client. Covered components are "@method", "@path"
// (the policy's built-in request minimum) + a client-controlled "content-type" field.
//
// Requires Docker. Run with: make test

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use httpmock::MockServer;

use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::{pdk_test, TestComposite};

use common::*;

const FLEX_PORT: Port = 8083;

const TRUSTED_PUB: &str = include_str!("keys/trusted-ec-public.pem");
const TRUSTED_PRIV: &str = include_str!("keys/trusted-ec-private-pkcs8.pem");
const UNTRUSTED_PRIV: &str = include_str!("keys/untrusted-ec-private-pkcs8.pem");

const CONTENT_TYPE: &str = "application/json";

/// Sign a GET to /mcp/ covering the policy's built-in minimum (@method, @path) plus content-type.
/// Signed at call time (created = now, expires = now + 120 s), as a real 9421 client would.
fn signed_get(priv_pem: &str) -> Signed {
    sign_9421(
        priv_pem,
        &[
            ("@method", "GET".to_string()),
            ("@path", "/mcp/".to_string()),
            ("content-type", CONTENT_TYPE.to_string()),
        ],
    )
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
                "name": "acme-publisher",
                "kid": "pub-key-1",
                "alg": "ecdsa-p256-sha256",
                "publicKeyPem": TRUSTED_PUB
            }]
        }))
        .build()
}

async fn harness() -> anyhow::Result<(TestComposite, String)> {
    let backend_config =
        HttpMockConfig::builder().port(80).version("latest").hostname("backend").build();
    let api_config = ApiConfig::builder()
        .name("mcpApi9421")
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
    let backend: HttpMock = composite.service()?;
    let mock = MockServer::connect_async(backend.socket()).await;
    mock.mock_async(|when, then| {
        when.path_contains("/mcp");
        then.status(202).body("upstream-ok");
    })
    .await;
    Ok((composite, flex_url))
}

/// GET the gateway with the given 9421 fields + content-type. Returns the HTTP status.
async fn get_signed(url: &str, sig_input: &str, signature: &str) -> anyhow::Result<u16> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{url}/mcp/"))
        .header("content-type", CONTENT_TYPE)
        .header("signature-input", sig_input)
        .header("signature", signature)
        .send()
        .await?;
    Ok(resp.status().as_u16())
}

#[pdk_test]
async fn rfc9421_valid_signature_passes() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let signed = signed_get(TRUSTED_PRIV);
    let status = get_signed(&url, &signed.input, &signed.signature).await?;
    assert_eq!(status, 202, "a valid RFC 9421 signature from the trusted key must reach upstream");
    Ok(())
}

#[pdk_test]
async fn rfc9421_absent_signature_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    let client = reqwest::Client::new();
    let resp =
        client.get(format!("{url}/mcp/")).header("content-type", CONTENT_TYPE).send().await?;
    assert_eq!(resp.status().as_u16(), 403, "no Signature-Input/Signature must be rejected");
    Ok(())
}

#[pdk_test]
async fn rfc9421_untrusted_key_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness().await?;
    // Same covered set + params (same keyid), but signed by an untrusted key.
    let signed = signed_get(UNTRUSTED_PRIV);
    let status = get_signed(&url, &signed.input, &signed.signature).await?;
    assert_eq!(status, 403, "a signature from an untrusted key must be rejected");
    Ok(())
}
