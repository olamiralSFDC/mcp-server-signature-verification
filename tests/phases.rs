// Integration tests for the previously-unproven policy capabilities, on a real Flex gateway:
//   * OUTBOUND / response phase (verifyResponse) — the upstream MCP server signs its RESPONSE and
//     the gateway verifies it. This is the core #34 "is the server who it says it is" case and was
//     untested end-to-end (every other suite uses verifyRequest).
//   * OBSERVE mode — a bad/absent signature is logged but ALLOWED through (rollout/soak).
//   * AUTO mechanism — prefers RFC 9421 when its fields are present, else the JWS header.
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

const TRUSTED_PUB: &str = include_str!("keys/trusted-ec-public.pem");
const TRUSTED_PRIV: &str = include_str!("keys/trusted-ec-private-pkcs8.pem");
const UNTRUSTED_PRIV: &str = include_str!("keys/untrusted-ec-private-pkcs8.pem");
const VALID_JWS: &str = include_str!("fixtures/valid.jws");
const CONTENT_TYPE: &str = "application/json";
const UPSTREAM_BODY: &str = "upstream-ok";

/// REQUEST-phase signature covering the built-in minimum (@method, @path) + content-type.
fn signed_request(priv_pem: &str) -> Signed {
    sign_9421(
        priv_pem,
        &[
            ("@method", "GET".to_string()),
            ("@path", "/mcp/".to_string()),
            ("content-type", CONTENT_TYPE.to_string()),
        ],
    )
}

/// RESPONSE-phase signature covering the built-in minimum (@status), signed by the upstream.
fn signed_response(priv_pem: &str, status: u16) -> Signed {
    sign_9421(priv_pem, &[("@status", status.to_string())])
}

fn response_headers(signed: Signed) -> Vec<(&'static str, String)> {
    vec![("signature-input", signed.input), ("signature", signed.signature)]
}

/// Generic harness: apply `cfg`, and have the backend return `resp_headers` on its 200 response.
async fn harness(
    port: Port,
    name: &str,
    cfg: serde_json::Value,
    resp_headers: Vec<(&'static str, String)>,
) -> anyhow::Result<(TestComposite, String)> {
    let backend_config =
        HttpMockConfig::builder().port(80).version("latest").hostname("backend").build();
    let api_config = ApiConfig::builder()
        .name(name)
        .upstream(&backend_config)
        .path("/mcp/")
        .port(port)
        .policies([PolicyConfig::builder().name(POLICY_NAME).configuration(cfg).build()])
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
        let mut t = then.status(200).body(UPSTREAM_BODY);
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
    let (_c, url) =
        harness(8085, "outboundOk", cfg, response_headers(signed_response(TRUSTED_PRIV, 200)))
            .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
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
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_eq!(resp.status().as_u16(), 403, "an unsigned upstream response must be rejected");
    Ok(())
}

fn outbound_cfg(extra: serde_json::Value) -> serde_json::Value {
    let mut cfg = serde_json::json!({
        "mechanism": "rfc9421", "verifyRequest": false, "verifyResponse": true
    });
    for (k, v) in extra.as_object().unwrap() {
        cfg.as_object_mut().unwrap().insert(k.clone(), v.clone());
    }
    pub_cfg(cfg)
}

/// A rejected response must be a local non-2xx reply that never carries the upstream payload.
async fn assert_blocked(resp: reqwest::Response, expect_status: u16) -> anyhow::Result<()> {
    assert_eq!(resp.status().as_u16(), expect_status);
    let body = resp.text().await?;
    assert!(!body.contains(UPSTREAM_BODY), "unverified upstream body leaked to client: {body}");
    assert!(body.contains("mcp_server_signature_verification_failed"), "got: {body}");
    Ok(())
}

#[pdk_test]
async fn outbound_untrusted_server_signature_is_rejected() -> anyhow::Result<()> {
    let (_c, url) = harness(
        8090,
        "outboundUntrusted",
        outbound_cfg(serde_json::json!({})),
        response_headers(signed_response(UNTRUSTED_PRIV, 200)),
    )
    .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_blocked(resp, 403).await
}

#[pdk_test]
async fn outbound_bad_signature_is_rejected() -> anyhow::Result<()> {
    // Signature minted for @status 500 but presented on a 200 response: base differs -> invalid.
    let (_c, url) = harness(
        8091,
        "outboundBadSig",
        outbound_cfg(serde_json::json!({})),
        response_headers(signed_response(TRUSTED_PRIV, 500)),
    )
    .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_blocked(resp, 403).await
}

#[pdk_test]
async fn outbound_signature_without_required_component_is_rejected() -> anyhow::Result<()> {
    // Valid signature, but it does not cover @status -> below the response minimum.
    let signed = sign_9421(TRUSTED_PRIV, &[("content-type", CONTENT_TYPE.to_string())]);
    let (_c, url) = harness(
        8092,
        "outboundMissingComponent",
        outbound_cfg(serde_json::json!({})),
        response_headers(signed),
    )
    .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_blocked(resp, 403).await
}

#[pdk_test]
async fn outbound_honours_reject_status_code() -> anyhow::Result<()> {
    let (_c, url) = harness(
        8093,
        "outboundRejectStatus",
        outbound_cfg(serde_json::json!({"rejectStatusCode": 502})),
        vec![],
    )
    .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_blocked(resp, 502).await
}

#[pdk_test]
async fn outbound_matching_content_digest_passes() -> anyhow::Result<()> {
    let signed = sign_9421(
        TRUSTED_PRIV,
        &[
            ("@status", "200".to_string()),
            ("content-digest", content_digest(UPSTREAM_BODY.as_bytes())),
        ],
    );
    let mut headers = response_headers(signed);
    headers.push(("content-digest", content_digest(UPSTREAM_BODY.as_bytes())));
    let (_c, url) =
        harness(8094, "outboundDigestOk", outbound_cfg(serde_json::json!({})), headers).await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await?, UPSTREAM_BODY);
    Ok(())
}

#[pdk_test]
async fn outbound_content_digest_mismatch_is_rejected() -> anyhow::Result<()> {
    // The signature (and the content-digest header) are genuine, but the body was swapped.
    let tampered = content_digest(b"what-the-server-actually-signed");
    let signed = sign_9421(
        TRUSTED_PRIV,
        &[("@status", "200".to_string()), ("content-digest", tampered.clone())],
    );
    let mut headers = response_headers(signed);
    headers.push(("content-digest", tampered));
    let (_c, url) =
        harness(8095, "outboundDigestBad", outbound_cfg(serde_json::json!({})), headers).await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_blocked(resp, 403).await
}

#[pdk_test]
async fn outbound_observe_mode_forwards_unsigned_response() -> anyhow::Result<()> {
    let (_c, url) = harness(
        8096,
        "outboundObserve",
        outbound_cfg(serde_json::json!({"enforcement": "observe"})),
        vec![],
    )
    .await?;
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await?, UPSTREAM_BODY);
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
    let resp = reqwest::Client::new().get(format!("{url}/mcp/")).send().await?;
    assert_eq!(resp.status().as_u16(), 200, "observe mode must ALLOW an unsigned request through");
    Ok(())
}

// ---- AUTO mechanism ----

#[pdk_test]
async fn auto_prefers_rfc9421_when_present() -> anyhow::Result<()> {
    let cfg = pub_cfg(serde_json::json!({
        "mechanism": "auto", "verifyRequest": true, "verifyResponse": false
    }));
    let (_c, url) = harness(8088, "autoRfc9421", cfg, vec![]).await?;
    let signed = signed_request(TRUSTED_PRIV);
    let resp = reqwest::Client::new()
        .get(format!("{url}/mcp/"))
        .header("content-type", CONTENT_TYPE)
        .header("signature-input", signed.input)
        .header("signature", signed.signature)
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 200, "auto must verify a present RFC 9421 signature");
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
