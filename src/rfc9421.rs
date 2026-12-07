// RFC 9421 — HTTP Message Signatures — verifier (standards-conformant primary mode).
//
// A sender signs selected components of the HTTP message in place and presents two fields:
//   Signature-Input: <label>=(<covered components>);created=..;keyid="..";alg="..";...
//   Signature:       <label>=:<base64 signature>:
// The verifier reconstructs the "signature base" from its OWN view of the message (the covered
// components, in order, one per line, ending with the @signature-params line), then verifies the
// signature over that base with the publisher's key.
//
// This module is PURE: it is handed the already-extracted HTTP component values (method, authority,
// path, and any covered header values) plus the raw field strings, so it has no gateway I/O and is
// fully unit-testable. Key resolution (keyid -> trusted publisher -> PEM, from Mode A/B/C) is done
// by the shared layer in lib.rs and is reused unchanged; this module only does 9421 wire parsing,
// signature-base reconstruction, and the raw signature verification over that base.
//
// Supported algorithms (RFC 9421 §3.3 / HTTP Signature Algorithms registry), built on the SAME
// RustCrypto crates as the rest of the policy:
//   ecdsa-p256-sha256, ecdsa-p384-sha384, rsa-pss-sha512, rsa-v1_5-sha256
// (HMAC and ed25519 are intentionally out of scope — no shared secret model; no ed25519 in-stack.)

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

/// Parsed, verifier-relevant pieces of the Signature-Input / Signature field pair, for one label.
#[derive(Debug, Clone, PartialEq)]
pub struct Sig9421 {
    /// The label (e.g. "sig1").
    pub label: String,
    /// Ordered covered-component identifiers exactly as they appear (e.g. `"@method"`, `"@authority"`,
    /// `"content-type"`), already lowercased/unquoted to their canonical identifier form.
    pub covered: Vec<String>,
    /// The verbatim inner-list + params text for this label from Signature-Input, i.e. everything
    /// after `<label>=`. This is the value of the `@signature-params` line in the signature base.
    pub params_raw: String,
    pub created: Option<i64>,
    pub expires: Option<i64>,
    pub keyid: Option<String>,
    pub alg: Option<String>,
    /// Raw signature bytes (base64-decoded from the `:...:` byte-sequence in Signature).
    pub signature: Vec<u8>,
}

/// The HTTP message facts the verifier needs to rebuild derived + field components. Supplied by the
/// caller (extracted from the gateway request/response), keeping this module pure.
pub struct MessageCtx<'a> {
    pub method: &'a str,        // for @method (uppercased per RFC)
    pub authority: &'a str,     // for @authority (host[:port], lowercased)
    pub scheme: &'a str,        // for @scheme
    pub path: &'a str,          // for @path
    pub query: Option<&'a str>, // for @query (includes leading '?')
    pub status: Option<u16>,    // for @status (responses)
    /// Lookup for a covered HTTP field by lowercase name -> its (already comma-joined) value.
    pub headers: &'a dyn Fn(&str) -> Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Base9421Error {
    Unsupported(String),
    MissingComponent(String),
    Malformed(String),
}

/// Parse a single-label Signature-Input + Signature pair. We support exactly one signature label
/// (the common case); if multiple are present, the caller selects which label to pass in.
///
/// `sig_input` is the full `Signature-Input` field value, `signature` the full `Signature` value.
/// `want_label` optionally pins which label to use; if None, the first label found is used.
pub fn parse(
    sig_input: &str,
    signature: &str,
    want_label: Option<&str>,
) -> Result<Sig9421, Base9421Error> {
    let (label, after) = split_label(sig_input)
        .ok_or_else(|| Base9421Error::Malformed("Signature-Input has no '<label>='".into()))?;
    if let Some(w) = want_label {
        if w != label {
            return Err(Base9421Error::Malformed(format!(
                "requested label '{w}' != first label '{label}'"
            )));
        }
    }
    let params_raw = after.trim().to_string();

    // Inner list is the parenthesised, space-separated quoted component ids: ("@method" "@path" ...)
    let open = params_raw
        .find('(')
        .ok_or_else(|| Base9421Error::Malformed("no '(' in inner list".into()))?;
    let close = params_raw
        .find(')')
        .ok_or_else(|| Base9421Error::Malformed("no ')' in inner list".into()))?;
    if close < open {
        return Err(Base9421Error::Malformed("')' before '(' in inner list".into()));
    }
    let inner = &params_raw[open + 1..close];
    let covered: Vec<String> = inner
        .split_whitespace()
        .map(|t| t.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if covered.is_empty() {
        return Err(Base9421Error::Malformed("empty covered-component list".into()));
    }

    // Parameters after the ')' : ;created=..;keyid="..";alg="..";expires=..
    let tail = &params_raw[close + 1..];
    let created = param_int(tail, "created");
    let expires = param_int(tail, "expires");
    let keyid = param_str(tail, "keyid");
    let alg = param_str(tail, "alg");

    // Signature field: <label>=:<base64>:
    let (sig_label, sig_after) = split_label(signature)
        .ok_or_else(|| Base9421Error::Malformed("Signature has no '<label>='".into()))?;
    if sig_label != label {
        return Err(Base9421Error::Malformed(format!(
            "Signature label '{sig_label}' != Signature-Input label '{label}'"
        )));
    }
    let sv = sig_after.trim();
    let bytes_b64 = sv.strip_prefix(':').and_then(|s| s.strip_suffix(':')).ok_or_else(|| {
        Base9421Error::Malformed("Signature value is not a :byte-sequence:".into())
    })?;
    let signature = B64
        .decode(bytes_b64)
        .map_err(|e| Base9421Error::Malformed(format!("Signature base64 decode failed: {e}")))?;

    Ok(Sig9421 {
        label: label.to_string(),
        covered,
        params_raw,
        created,
        expires,
        keyid,
        alg,
        signature,
    })
}

/// Reconstruct the RFC 9421 signature base from the covered components + message context.
/// Each covered component becomes a line: `"<id>": <value>\n`; the final line is
/// `"@signature-params": <params_raw>` with NO trailing newline.
pub fn signature_base(sig: &Sig9421, ctx: &MessageCtx) -> Result<String, Base9421Error> {
    let mut base = String::new();
    for id in &sig.covered {
        let value = component_value(id, ctx)?;
        base.push('"');
        base.push_str(id);
        base.push_str("\": ");
        base.push_str(&value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(&sig.params_raw);
    Ok(base)
}

/// Resolve a single covered component's value from the message context.
fn component_value(id: &str, ctx: &MessageCtx) -> Result<String, Base9421Error> {
    // Derived components start with '@'. Parameterized ids (e.g. `"@query-param";name="x"` or the
    // request-binding `;req` parameter from RFC 9421 §4.2) are not supported in this build —
    // reject rather than silently mis-handle. The `;req` form is specifically used to bind a
    // response signature to a request component, which this policy version does not support:
    // response signatures must cover @status and content-digest rather than request path/method.
    if id.contains(';') {
        return Err(Base9421Error::Unsupported(format!(
            "parameterized components (;req) are not yet supported; \
             response signatures cannot bind to request path/method in this version (component '{id}')"
        )));
    }
    match id {
        "@method" => Ok(ctx.method.to_ascii_uppercase()),
        "@authority" => Ok(ctx.authority.to_ascii_lowercase()),
        "@scheme" => Ok(ctx.scheme.to_ascii_lowercase()),
        "@path" => Ok(ctx.path.to_string()),
        "@query" => Ok(ctx.query.unwrap_or("?").to_string()),
        "@target-uri" | "@request-target" => Err(Base9421Error::Unsupported(id.to_string())),
        "@status" => ctx
            .status
            .map(|s| s.to_string())
            .ok_or_else(|| Base9421Error::MissingComponent("@status".into())),
        _ if id.starts_with('@') => Err(Base9421Error::Unsupported(id.to_string())),
        // Regular HTTP field: value is the field value (RFC 9421 field canonicalization: trim OWS;
        // the caller supplies already comma-joined multi-value fields).
        name => (ctx.headers)(name)
            .map(|v| v.trim().to_string())
            .ok_or_else(|| Base9421Error::MissingComponent(name.to_string())),
    }
}

/// Supported RFC 9421 algorithms. Returned so lib.rs can enforce its allowlist consistently.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Alg9421 {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    RsaPssSha512,
    RsaV15Sha256,
}

pub fn alg_from_str(s: &str) -> Option<Alg9421> {
    match s {
        "ecdsa-p256-sha256" => Some(Alg9421::EcdsaP256Sha256),
        "ecdsa-p384-sha384" => Some(Alg9421::EcdsaP384Sha384),
        "rsa-pss-sha512" => Some(Alg9421::RsaPssSha512),
        "rsa-v1_5-sha256" => Some(Alg9421::RsaV15Sha256),
        _ => None,
    }
}

/// Verify the signature over the reconstructed base using the publisher's SPKI PEM public key.
/// Returns Ok(()) on a valid signature. Pure crypto; no I/O.
pub fn verify(alg: Alg9421, pem: &str, base: &[u8], signature: &[u8]) -> Result<(), String> {
    match alg {
        Alg9421::EcdsaP256Sha256 => {
            use p256::ecdsa::signature::Verifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            use p256::pkcs8::DecodePublicKey;
            let vk = VerifyingKey::from_public_key_pem(pem)
                .map_err(|e| format!("P-256 key parse: {e}"))?;
            let sig = Signature::from_slice(signature)
                .map_err(|e| format!("P-256 signature parse: {e}"))?;
            vk.verify(base, &sig).map_err(|e| format!("P-256 verify: {e}"))
        }
        Alg9421::EcdsaP384Sha384 => {
            use p384::ecdsa::signature::Verifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            use p384::pkcs8::DecodePublicKey;
            let vk = VerifyingKey::from_public_key_pem(pem)
                .map_err(|e| format!("P-384 key parse: {e}"))?;
            let sig = Signature::from_slice(signature)
                .map_err(|e| format!("P-384 signature parse: {e}"))?;
            vk.verify(base, &sig).map_err(|e| format!("P-384 verify: {e}"))
        }
        Alg9421::RsaPssSha512 => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::pss::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let pk = rsa::RsaPublicKey::from_public_key_pem(pem)
                .map_err(|e| format!("RSA key parse: {e}"))?;
            let vk: VerifyingKey<sha2::Sha512> = VerifyingKey::new(pk);
            let sig = Signature::try_from(signature)
                .map_err(|e| format!("RSA-PSS signature parse: {e}"))?;
            vk.verify(base, &sig).map_err(|e| format!("RSA-PSS verify: {e}"))
        }
        Alg9421::RsaV15Sha256 => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let pk = rsa::RsaPublicKey::from_public_key_pem(pem)
                .map_err(|e| format!("RSA key parse: {e}"))?;
            let vk: VerifyingKey<sha2::Sha256> = VerifyingKey::new(pk);
            let sig = Signature::try_from(signature)
                .map_err(|e| format!("RSA-v1_5 signature parse: {e}"))?;
            vk.verify(base, &sig).map_err(|e| format!("RSA-v1_5 verify: {e}"))
        }
    }
}

// ---- small structured-fields helpers (sufficient for the subset we accept) ----

/// Split `<label>=<rest>` at the first '='. Returns (label, rest).
fn split_label(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    let eq = s.find('=')?;
    let label = s[..eq].trim();
    if label.is_empty() {
        return None;
    }
    Some((label, &s[eq + 1..]))
}

/// Extract an integer parameter `;name=<int>` from a params tail.
fn param_int(tail: &str, name: &str) -> Option<i64> {
    param_raw(tail, name).and_then(|v| v.trim().parse::<i64>().ok())
}

/// Extract a string parameter `;name="<value>"` (quotes stripped) from a params tail.
fn param_str(tail: &str, name: &str) -> Option<String> {
    param_raw(tail, name).map(|v| v.trim().trim_matches('"').to_string())
}

/// Find the raw text of `;name=...` up to the next ';'.
fn param_raw(tail: &str, name: &str) -> Option<String> {
    let needle = format!(";{name}=");
    let start = tail.find(&needle)? + needle.len();
    let rest = &tail[start..];
    let end = rest.find(';').unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    //! Unit tests for the pure 9421 logic: parsing, signature-base reconstruction, algorithm
    //! mapping, and real round-trip verification (sign a base with a test key, verify it here).
    use super::*;

    fn headers_fn(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<String> {
        move |name: &str| {
            pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn parses_input_and_signature() {
        let si = r#"sig1=("@method" "@authority" "@path" "content-type");created=1700000000;keyid="pub-key-1";alg="ecdsa-p256-sha256""#;
        let sg = "sig1=:YWJj:"; // base64("abc")
        let s = parse(si, sg, None).expect("parse");
        assert_eq!(s.label, "sig1");
        assert_eq!(s.covered, vec!["@method", "@authority", "@path", "content-type"]);
        assert_eq!(s.created, Some(1700000000));
        assert_eq!(s.keyid.as_deref(), Some("pub-key-1"));
        assert_eq!(s.alg.as_deref(), Some("ecdsa-p256-sha256"));
        assert_eq!(s.signature, b"abc");
    }

    #[test]
    fn rejects_label_mismatch_between_fields() {
        let si = r#"sig1=("@method");created=1"#;
        let sg = "sigX=:YWJj:";
        assert!(parse(si, sg, None).is_err());
    }

    #[test]
    fn builds_canonical_signature_base() {
        let si = r#"sig1=("@method" "@path" "content-type");created=1700000000;keyid="k";alg="ecdsa-p256-sha256""#;
        let sg = "sig1=:YWJj:";
        let s = parse(si, sg, None).unwrap();
        let h = headers_fn(&[("content-type", "application/json")]);
        let ctx = MessageCtx {
            method: "post",
            authority: "mcp.example.com",
            scheme: "https",
            path: "/mcp/",
            query: None,
            status: None,
            headers: &h,
        };
        let base = signature_base(&s, &ctx).unwrap();
        let expected = concat!(
            "\"@method\": POST\n",
            "\"@path\": /mcp/\n",
            "\"content-type\": application/json\n",
            "\"@signature-params\": ",
        );
        assert!(base.starts_with(expected), "base was:\n{base}");
        assert!(base.trim_end().ends_with("alg=\"ecdsa-p256-sha256\""));
        // @method uppercased, no trailing newline after @signature-params line
        assert!(!base.ends_with('\n'));
    }

    #[test]
    fn missing_covered_header_is_error() {
        let si = r#"sig1=("content-type");created=1"#;
        let sg = "sig1=:YWJj:";
        let s = parse(si, sg, None).unwrap();
        let h = headers_fn(&[]);
        let ctx = MessageCtx {
            method: "GET",
            authority: "a",
            scheme: "https",
            path: "/",
            query: None,
            status: None,
            headers: &h,
        };
        assert_eq!(
            signature_base(&s, &ctx),
            Err(Base9421Error::MissingComponent("content-type".into()))
        );
    }

    #[test]
    fn parameterized_component_rejected() {
        let si = r#"sig1=("@query-param";name="x");created=1"#;
        let sg = "sig1=:YWJj:";
        let s = parse(si, sg, None).unwrap();
        let h = headers_fn(&[]);
        let ctx = MessageCtx {
            method: "GET",
            authority: "a",
            scheme: "https",
            path: "/",
            query: None,
            status: None,
            headers: &h,
        };
        assert!(matches!(signature_base(&s, &ctx), Err(Base9421Error::Unsupported(_))));
    }

    #[test]
    fn alg_mapping() {
        assert_eq!(alg_from_str("ecdsa-p256-sha256"), Some(Alg9421::EcdsaP256Sha256));
        assert_eq!(alg_from_str("ecdsa-p384-sha384"), Some(Alg9421::EcdsaP384Sha384));
        assert_eq!(alg_from_str("rsa-pss-sha512"), Some(Alg9421::RsaPssSha512));
        assert_eq!(alg_from_str("rsa-v1_5-sha256"), Some(Alg9421::RsaV15Sha256));
        assert_eq!(alg_from_str("hmac-sha256"), None);
    }

    #[test]
    fn parses_created_and_expires() {
        // Temporal params the policy's 9421 path checks (created-in-future / expired).
        let si = r#"sig1=("@method");created=1700000000;expires=1700003600;keyid="k";alg="ecdsa-p256-sha256""#;
        let s = parse(si, "sig1=:YWJj:", None).unwrap();
        assert_eq!(s.created, Some(1700000000));
        assert_eq!(s.expires, Some(1700003600));
    }

    #[test]
    fn status_component_for_response_phase() {
        // The outbound/response phase covers @status; confirm it reconstructs from the ctx.
        let si = r#"sig1=("@status" "content-type");created=1;keyid="k";alg="ecdsa-p256-sha256""#;
        let s = parse(si, "sig1=:YWJj:", None).unwrap();
        let h = headers_fn(&[("content-type", "application/json")]);
        let ctx = MessageCtx {
            method: "",
            authority: "",
            scheme: "",
            path: "",
            query: None,
            status: Some(200),
            headers: &h,
        };
        let base = signature_base(&s, &ctx).unwrap();
        assert!(
            base.starts_with("\"@status\": 200\n\"content-type\": application/json\n"),
            "base: {base}"
        );
    }

    /// Issue #11: in the response phase, ctx.method/path/authority/scheme are set to "" because
    /// those request-target components are unavailable on the response path. A signature covering
    /// @path without the RFC 9421 §4.2 ";req" parameter would silently verify against "" — a
    /// correctness trap. This test documents that raw component_value returns "" for @path in a
    /// response-phase ctx, confirming the silent-success trap that lib.rs's response-phase guard
    /// (verify_rfc9421_async, ctx.status.is_some() check) prevents.
    #[test]
    fn response_ctx_path_resolves_to_empty_string() {
        let h = headers_fn(&[]);
        // Response-phase ctx: status is set, request-target fields are intentionally blank.
        let ctx = MessageCtx {
            method: "",
            authority: "",
            scheme: "",
            path: "",
            query: None,
            status: Some(200),
            headers: &h,
        };
        let si = r#"sig1=("@path");created=1;keyid="k";alg="ecdsa-p256-sha256""#;
        let s = parse(si, "sig1=:YWJj:", None).unwrap();
        let base = signature_base(&s, &ctx).unwrap();
        // @path resolves to "" — not a useful value to protect, confirming the guard is necessary.
        assert!(
            base.starts_with("\"@path\": \n"),
            "response ctx: @path resolves to empty string — base: {base:?}"
        );
        // lib.rs rejects this before reaching signature_base via the response_covers_request_component
        // check (ctx.status.is_some() && component in [@method, @path, @authority, @scheme]).
        assert!(s.covered.contains(&"@path".to_string()));
    }

    #[test]
    fn rsa_v1_5_round_trip_verifies() {
        // End-to-end for the rsa-v1_5-sha256 algorithm path (PKCS#1 v1.5).
        use rsa::pkcs1v15::{Signature, SigningKey};
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::{SignatureEncoding, Signer};
        let priv_pem = include_str!("../tests/keys/trusted-rsa-private-pkcs8.pem");
        let pub_pem = include_str!("../tests/keys/trusted-rsa-public.pem");
        let sk = rsa::RsaPrivateKey::from_pkcs8_pem(priv_pem).unwrap();
        let signer: SigningKey<sha2::Sha256> = SigningKey::new(sk);
        let base = b"\"@method\": GET\n\"@signature-params\": (\"@method\")";
        let sig: Signature = signer.sign(base);
        assert!(verify(Alg9421::RsaV15Sha256, pub_pem, base, &sig.to_bytes()).is_ok());
        // wrong message must fail
        assert!(verify(Alg9421::RsaV15Sha256, pub_pem, b"tampered", &sig.to_bytes()).is_err());
    }

    #[test]
    fn ecdsa_p256_round_trip_verifies() {
        // Sign a reconstructed base with the trusted EC test key, then verify through this module.
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        use p256::pkcs8::DecodePrivateKey;
        let priv_pem = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
        let pub_pem = include_str!("../tests/keys/trusted-ec-public.pem");
        let sk = SigningKey::from_pkcs8_pem(priv_pem).unwrap();

        let si = r#"sig1=("@method" "@path");created=1700000000;keyid="pub-key-1";alg="ecdsa-p256-sha256""#;
        // placeholder signature; we recompute below
        let s0 = parse(si, "sig1=:YWJj:", None).unwrap();
        let h = headers_fn(&[]);
        let ctx = MessageCtx {
            method: "POST",
            authority: "mcp.bv",
            scheme: "https",
            path: "/mcp/",
            query: None,
            status: None,
            headers: &h,
        };
        let base = signature_base(&s0, &ctx).unwrap();

        let sig: Signature = sk.sign(base.as_bytes());
        assert!(verify(Alg9421::EcdsaP256Sha256, pub_pem, base.as_bytes(), &sig.to_bytes()).is_ok());

        // tampered base must fail
        let bad = base.replace("/mcp/", "/evil/");
        assert!(verify(Alg9421::EcdsaP256Sha256, pub_pem, bad.as_bytes(), &sig.to_bytes()).is_err());
    }

    #[test]
    fn rsa_pss_round_trip_verifies() {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::pss::{Signature, SigningKey};
        use rsa::signature::{RandomizedSigner, SignatureEncoding};
        let priv_pem = include_str!("../tests/keys/trusted-rsa-private-pkcs8.pem");
        let pub_pem = include_str!("../tests/keys/trusted-rsa-public.pem");
        let sk = rsa::RsaPrivateKey::from_pkcs8_pem(priv_pem).unwrap();
        let signer: SigningKey<sha2::Sha512> = SigningKey::new(sk);
        let base = b"\"@method\": GET\n\"@signature-params\": (\"@method\")";
        let mut rng = rand_core_stub();
        let sig: Signature = signer.sign_with_rng(&mut rng, base);
        assert!(verify(Alg9421::RsaPssSha512, pub_pem, base, &sig.to_bytes()).is_ok());
    }

    // Minimal deterministic RNG for the PSS test salt (test-only; PSS verify doesn't need the salt).
    fn rand_core_stub() -> impl rsa::signature::rand_core::CryptoRngCore {
        use rsa::signature::rand_core::{CryptoRng, RngCore};
        struct Z(u64);
        impl RngCore for Z {
            fn next_u32(&mut self) -> u32 {
                self.0 = self.0.wrapping_add(0x9E3779B9);
                self.0 as u32
            }
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                self.0
            }
            fn fill_bytes(&mut self, d: &mut [u8]) {
                for b in d {
                    *b = self.next_u32() as u8;
                }
            }
            fn try_fill_bytes(
                &mut self,
                d: &mut [u8],
            ) -> Result<(), rsa::signature::rand_core::Error> {
                self.fill_bytes(d);
                Ok(())
            }
        }
        impl CryptoRng for Z {}
        Z(0x1234_5678)
    }

    /// Issue #11: in the response phase, ctx.method/path/authority/scheme are set to "" because
    /// those request-target components are unavailable on the response path. A signature covering
    /// @path without the RFC 9421 §4.2 ";req" parameter would silently verify against "" — a
    /// correctness trap. This test documents that raw component_value returns "" for @path in a
    /// response-phase ctx, confirming the silent-success trap that lib.rs's response-phase guard
    /// (verify_rfc9421_async, ctx.status.is_some() check) prevents.
    #[test]
    fn response_ctx_path_resolves_to_empty_string() {
        let h = headers_fn(&[]);
        let ctx = MessageCtx {
            method: "",
            authority: "",
            scheme: "",
            path: "",
            query: None,
            status: Some(200),
            headers: &h,
        };
        assert_eq!(
            component_value("@path", &ctx).unwrap(),
            "",
            "@path in a response ctx must resolve to empty string"
        );
    }
}
