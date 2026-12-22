// Mints JWS + JWKS fixtures for integration tests, signed with / derived from the test keys.
// Run: cargo run --example mint_fixtures  (native target)
#![allow(clippy::unwrap_used, clippy::expect_used)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::DecodePublicKey;
use pdk_jwt_lib::api::model::{JWTClaims, SigningAlgorithm, SigningKeyLength};
use pdk_jwt_lib::api::JwtGenerator;
use serde_json::{json, Value};
use std::collections::HashMap;

fn mint(priv_pem: &str, publisher: &str, kid: &str, exp_offset: i64) -> String {
    use chrono::{TimeZone, Utc};
    let mut claims: HashMap<String, Value> = HashMap::new();
    claims.insert("publisher".into(), Value::String(publisher.into()));
    let mut headers: HashMap<String, Value> = HashMap::new();
    headers.insert("alg".into(), Value::String("ES256".into()));
    headers.insert("kid".into(), Value::String(kid.into()));
    let exp = Utc.timestamp_opt(Utc::now().timestamp() + exp_offset, 0).unwrap();
    let c = JWTClaims::new(Some(exp), None, None, claims, headers).unwrap();
    let g = JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, priv_pem).unwrap();
    g.jwt(c).unwrap()
}

/// Build a single EC P-256 JWK (as an IdP serves it) from a public PEM, under the given kid.
fn ec_jwk(pub_pem: &str, kid: &str) -> Value {
    let pk = p256::PublicKey::from_public_key_pem(pub_pem).unwrap();
    let ep = pk.to_sec1_point(false); // uncompressed 0x04||x||y
    json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(ep.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(ep.y().unwrap()),
    })
}

fn main() {
    let trusted = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
    let trusted_pub = include_str!("../tests/keys/trusted-ec-public.pem");
    let untrusted = include_str!("../tests/keys/untrusted-ec-private-pkcs8.pem");
    let untrusted_pub = include_str!("../tests/keys/untrusted-ec-public.pem");
    std::fs::create_dir_all("tests/fixtures").unwrap();

    // --- JWS fixtures (Mode A + Mode B) ---
    // Long expiry (~10 years) so integration fixtures don't expire mid-development. These are
    // demo-only tokens signed by throwaway test keys; the policy's expiry logic is covered by the
    // unit tests (which mint with controlled exp). 10y = 315360000s.
    const TEN_YEARS: i64 = 315_360_000;
    // valid, trusted
    std::fs::write(
        "tests/fixtures/valid.jws",
        mint(trusted, "acme-publisher", "pub-key-1", TEN_YEARS),
    )
    .unwrap();
    // signed by untrusted key (claims acme-publisher) -> must be rejected
    std::fs::write(
        "tests/fixtures/untrusted.jws",
        mint(untrusted, "acme-publisher", "pub-key-1", TEN_YEARS),
    )
    .unwrap();
    // valid, trusted, but minted under a ROTATED kid (pub-key-2) -> exercises JWKS kid selection
    std::fs::write(
        "tests/fixtures/valid-rotated.jws",
        mint(trusted, "acme-publisher", "pub-key-2", TEN_YEARS),
    )
    .unwrap();

    // --- JWKS fixtures (Mode B) served by the mock IdP backend ---
    // Standard set: the trusted key under kid pub-key-1.
    let jwks = json!({ "keys": [ ec_jwk(trusted_pub, "pub-key-1") ] });
    std::fs::write("tests/fixtures/jwks.json", serde_json::to_vec_pretty(&jwks).unwrap()).unwrap();

    // Rotated set: the trusted key is now published under pub-key-2 (key rotation at the IdP).
    let jwks_rotated = json!({ "keys": [ ec_jwk(trusted_pub, "pub-key-2") ] });
    std::fs::write(
        "tests/fixtures/jwks-rotated.json",
        serde_json::to_vec_pretty(&jwks_rotated).unwrap(),
    )
    .unwrap();

    // Untrusted set: a DIFFERENT key published under the expected kid -> signature must fail.
    let jwks_untrusted = json!({ "keys": [ ec_jwk(untrusted_pub, "pub-key-1") ] });
    std::fs::write(
        "tests/fixtures/jwks-untrusted.json",
        serde_json::to_vec_pretty(&jwks_untrusted).unwrap(),
    )
    .unwrap();

    println!("fixtures written to tests/fixtures/ (JWS + JWKS)");
}
