// Copyright 2026 Salesforce, Inc. All rights reserved.

// This module contains common Rust stuff shared between test files.
#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

// Directory where the policies implementations are stored.
pub const POLICY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/wasm32-wasip1/release");

// Directory with the common configurations for tests.
pub const COMMON_CONFIG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/config");

// PDK names the implementation "<implementation_asset_id>-v<major>-<minor>"; derive it from the
// crate version so a version bump cannot leave the harness pointing at a policy that never loads.
// (Cross-check with `make show-policy-ref-name`.)
pub const POLICY_NAME: &str = concat!(
    "mcp-server-signature-verification-flex-v",
    env!("CARGO_PKG_VERSION_MAJOR"),
    "-",
    env!("CARGO_PKG_VERSION_MINOR")
);

pub const KEY_ID: &str = "pub-key-1";
pub const ALG: &str = "ecdsa-p256-sha256";

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

/// `Content-Digest` header value (RFC 9530, sha-256) for `body`.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", B64.encode(Sha256::digest(body)))
}

/// RFC 9421 `Signature-Input` + `Signature` header values.
pub struct Signed {
    pub input: String,
    pub signature: String,
}

/// Sign `components` (name, resolved value) with `priv_pem` the way a real 9421 client/server
/// would: created = now, expires = now + 120 s (inside the policy's 300 s lifetime cap), so the
/// result is valid whenever the test runs.
pub fn sign_9421(priv_pem: &str, components: &[(&str, String)]) -> Signed {
    sign_9421_at(priv_pem, components, now_unix(), Some(now_unix() + 120))
}

/// As [`sign_9421`] but with explicit `created` / `expires` (None = omit the parameter).
pub fn sign_9421_at(
    priv_pem: &str,
    components: &[(&str, String)],
    created: i64,
    expires: Option<i64>,
) -> Signed {
    let names: Vec<String> = components.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    let mut params = format!("({});created={created}", names.join(" "));
    if let Some(e) = expires {
        params.push_str(&format!(";expires={e}"));
    }
    params.push_str(&format!(";keyid=\"{KEY_ID}\";alg=\"{ALG}\""));
    let mut base = String::new();
    for (n, v) in components {
        base.push_str(&format!("\"{n}\": {v}\n"));
    }
    base.push_str(&format!("\"@signature-params\": {params}"));
    let sk = SigningKey::from_pkcs8_pem(priv_pem).expect("load EC private key");
    let sig: Signature = sk.sign(base.as_bytes());
    Signed {
        input: format!("sig1={params}"),
        signature: format!("sig1=:{}:", B64.encode(sig.to_bytes())),
    }
}
