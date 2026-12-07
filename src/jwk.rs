// JWK -> SPKI-PEM conversion (Mode B, JWKS key source).
//
// JWKS endpoints (Entra ID, Okta, Auth0, …) publish public keys as JWK JSON objects
// ({kty,n,e} for RSA, {kty,crv,x,y} for EC). pdk-jwt-lib's SignatureValidator is PEM-only
// and has no JWK support, so we convert a selected JWK into an SPKI PEM ("BEGIN PUBLIC KEY")
// here, then hand that PEM to the existing validator path — Mode A and Mode B converge.
//
// The conversion is built on the SAME crypto crates pdk-jwt-lib already depends on
// (rsa 0.9, p256/p384 0.14), so no second crypto stack enters the WASM. This module is pure
// (no gateway I/O) and fully unit-testable.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

// NOTE: rsa (spki 0.7) and p256/p384 (spki 0.8) pull DIFFERENT spki versions, so the
// EncodePublicKey trait + LineEnding are NOT interchangeable across them. Each conversion arm
// therefore imports the trait/types from ITS OWN crate's re-exported pkcs8 module.

/// A single JSON Web Key as served in a JWKS `keys[]` array. Unknown fields are ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    /// Advertised algorithm; retained for diagnostics/logging. Key selection is by kid + the
    /// token header alg, so this is not used as a gate.
    #[allow(dead_code)]
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    // RSA
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    // EC
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    // Some providers mark a key as sig/enc use; only "sig" (or absent) is usable for verification.
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
}

/// A parsed JWK Set.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwks {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl Jwks {
    /// Parse a JWKS document (raw bytes from the endpoint).
    pub fn parse(bytes: &[u8]) -> Result<Jwks, String> {
        serde_json::from_slice(bytes).map_err(|e| format!("JWKS JSON parse failed: {e}"))
    }

    /// Select the key to verify a token with.
    ///
    /// - If the token presents a `kid`, only an exact match in the set is accepted; if no key
    ///   carries that `kid` the result is `None` (strict kid binding — no fallback).
    /// - If the token presents no `kid` and the set contains exactly one signing key, that key
    ///   is returned (lenient single-key fallback).
    ///
    /// Keys explicitly marked `use == "enc"` are never selected.
    pub fn select<'a>(&'a self, token_kid: Option<&str>) -> Option<&'a Jwk> {
        let usable = |k: &&Jwk| k.use_.as_deref() != Some("enc");
        if let Some(kid) = token_kid {
            // Strict: kid was provided — only an exact match is acceptable.
            return self
                .keys
                .iter()
                .filter(usable)
                .find(|k| k.kid.as_deref() == Some(kid));
        }
        // Lenient: no kid in token — use the single key when unambiguous.
        let mut it = self.keys.iter().filter(usable);
        match (it.next(), it.next()) {
            (Some(only), None) => Some(only), // exactly one usable key → unambiguous
            _ => None,
        }
    }
}

/// Convert a JWK into an SPKI PEM public key ("-----BEGIN PUBLIC KEY-----").
/// Supports RSA (`kty=RSA`) and EC P-256/P-384 (`kty=EC`, `crv=P-256|P-384`).
pub fn jwk_to_pem(jwk: &Jwk) -> Result<String, String> {
    match jwk.kty.as_str() {
        "RSA" => rsa_jwk_to_pem(jwk),
        "EC" => ec_jwk_to_pem(jwk),
        other => Err(format!("unsupported JWK kty '{other}' (only RSA, EC)")),
    }
}

fn b64url(field: &str, v: &Option<String>) -> Result<Vec<u8>, String> {
    let s = v
        .as_deref()
        .ok_or_else(|| format!("JWK missing '{field}'"))?;
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| format!("JWK '{field}' is not valid base64url: {e}"))
}

fn rsa_jwk_to_pem(jwk: &Jwk) -> Result<String, String> {
    use rsa::pkcs8::{EncodePublicKey, LineEnding};
    use rsa::traits::PublicKeyParts;
    use rsa::{BigUint, RsaPublicKey};

    let n = BigUint::from_bytes_be(&b64url("n", &jwk.n)?);
    let e = BigUint::from_bytes_be(&b64url("e", &jwk.e)?);
    let key = RsaPublicKey::new(n, e).map_err(|e| format!("invalid RSA public key: {e}"))?;
    // Guard against absurd/degenerate moduli (also rejected by rsa::new, belt-and-suspenders).
    if key.size() < 256 {
        return Err("RSA key too small (< 2048-bit)".to_string());
    }
    key.to_public_key_pem(LineEnding::LF)
        .map_err(|e| format!("RSA SPKI PEM encode failed: {e}"))
}

fn ec_jwk_to_pem(jwk: &Jwk) -> Result<String, String> {
    use p256::pkcs8::{EncodePublicKey, LineEnding};
    let crv = jwk.crv.as_deref().ok_or("EC JWK missing 'crv'")?;
    let x = b64url("x", &jwk.x)?;
    let y = b64url("y", &jwk.y)?;
    // SEC1 uncompressed point: 0x04 || X || Y, each coordinate fixed-width for the curve.
    match crv {
        "P-256" => {
            check_len(&x, &y, 32, crv)?;
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let pk = p256::PublicKey::from_sec1_bytes(&sec1)
                .map_err(|e| format!("invalid P-256 point: {e}"))?;
            pk.to_public_key_pem(LineEnding::LF)
                .map_err(|e| format!("P-256 SPKI PEM encode failed: {e}"))
        }
        "P-384" => {
            check_len(&x, &y, 48, crv)?;
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let pk = p384::PublicKey::from_sec1_bytes(&sec1)
                .map_err(|e| format!("invalid P-384 point: {e}"))?;
            pk.to_public_key_pem(LineEnding::LF)
                .map_err(|e| format!("P-384 SPKI PEM encode failed: {e}"))
        }
        other => Err(format!(
            "unsupported EC curve '{other}' (only P-256, P-384)"
        )),
    }
}

fn check_len(x: &[u8], y: &[u8], want: usize, crv: &str) -> Result<(), String> {
    if x.len() != want || y.len() != want {
        return Err(format!(
            "EC {crv} coordinates must be {want} bytes (got x={}, y={})",
            x.len(),
            y.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round-trip tests: take a known public key, express it as a JWK, convert back to PEM,
    //! and confirm the PEM both parses and (crucially) is accepted by pdk-jwt-lib's validators —
    //! i.e. a JWS signed by the matching private key verifies against the JWK-derived PEM.
    use super::*;
    use pdk_jwt_lib::api::model::{JWTClaims, SigningAlgorithm, SigningKeyLength};
    use pdk_jwt_lib::api::{JwtGenerator, SignatureValidator};
    use serde_json::{json, Value};
    use std::collections::HashMap;

    // ---- EC P-256: derive the JWK from our test keypair, convert, verify a real JWS ----
    const EC_PRIV: &str = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
    const EC_PUB: &str = include_str!("../tests/keys/trusted-ec-public.pem");

    /// Build the P-256 JWK (x,y) from the known public PEM, so the test is self-contained.
    fn ec_jwk_from_pub() -> Jwk {
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::pkcs8::DecodePublicKey;
        let pk = p256::PublicKey::from_public_key_pem(EC_PUB).expect("read EC pub");
        let ep = pk.to_sec1_point(false); // uncompressed 0x04||x||y
        Jwk {
            kty: "EC".into(),
            kid: Some("pub-key-1".into()),
            alg: Some("ES256".into()),
            crv: Some("P-256".into()),
            n: None,
            e: None,
            x: Some(URL_SAFE_NO_PAD.encode(ep.x().unwrap())),
            y: Some(URL_SAFE_NO_PAD.encode(ep.y().unwrap())),
            use_: Some("sig".into()),
        }
    }

    fn sign_es256(publisher: &str, kid: &str) -> String {
        let mut claims: HashMap<String, Value> = HashMap::new();
        claims.insert("publisher".into(), Value::String(publisher.into()));
        let mut headers: HashMap<String, Value> = HashMap::new();
        headers.insert("alg".into(), Value::String("ES256".into()));
        headers.insert("kid".into(), Value::String(kid.into()));
        let jwt_claims = JWTClaims::new(None, None, None, claims, headers).unwrap();
        JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, EC_PRIV)
            .unwrap()
            .jwt(jwt_claims)
            .unwrap()
    }

    #[test]
    fn ec_p256_jwk_converts_and_validates_real_jws() {
        let jwk = ec_jwk_from_pub();
        let pem = jwk_to_pem(&jwk).expect("convert EC JWK");
        assert!(pem.contains("BEGIN PUBLIC KEY"), "must be SPKI PEM");
        // The converted PEM must be byte-usable by the validator on a real token.
        let token = sign_es256("acme-publisher", "pub-key-1");
        let validator =
            SignatureValidator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, pem).unwrap();
        assert!(
            validator.validate(token).is_ok(),
            "JWK-derived PEM must verify a real JWS"
        );
    }

    #[test]
    fn ec_jwk_matches_original_pem() {
        // Converting the key's JWK should reproduce the same SPKI PEM as the original file.
        let pem = jwk_to_pem(&ec_jwk_from_pub()).unwrap();
        assert_eq!(
            pem.trim(),
            EC_PUB.trim(),
            "round-tripped PEM must equal the original"
        );
    }

    // ---- RSA: derive the JWK (n,e) from a real 2048-bit public key, convert, round-trip ----
    const RSA_PUB: &str = include_str!("../tests/keys/trusted-rsa-public.pem");

    fn rsa_jwk_from_pub() -> Jwk {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::traits::PublicKeyParts;
        let pk = rsa::RsaPublicKey::from_public_key_pem(RSA_PUB).expect("read RSA pub");
        Jwk {
            kty: "RSA".into(),
            kid: Some("rsa-1".into()),
            alg: Some("RS256".into()),
            crv: None,
            n: Some(URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be())),
            e: Some(URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be())),
            x: None,
            y: None,
            use_: Some("sig".into()),
        }
    }

    #[test]
    fn rsa_jwk_converts_to_spki_pem_and_round_trips() {
        let pem = jwk_to_pem(&rsa_jwk_from_pub()).expect("convert RSA JWK");
        assert!(pem.contains("BEGIN PUBLIC KEY"));
        // Must re-parse as RSA (same decoder pdk-jwt-lib uses) and equal the original key.
        use rsa::pkcs8::DecodePublicKey;
        rsa::RsaPublicKey::from_public_key_pem(&pem).expect("PEM must re-parse as RSA");
        assert_eq!(
            pem.trim(),
            RSA_PUB.trim(),
            "round-tripped RSA PEM must equal the original"
        );
    }

    #[test]
    fn rejects_unsupported_kty() {
        let jwk: Jwk = serde_json::from_value(json!({"kty":"oct","k":"AAAA"})).unwrap();
        assert!(jwk_to_pem(&jwk).is_err());
    }

    #[test]
    fn rejects_bad_base64() {
        let jwk: Jwk = serde_json::from_value(json!({
            "kty":"RSA","e":"AQAB","n":"!!!not-base64!!!"
        }))
        .unwrap();
        assert!(jwk_to_pem(&jwk).is_err());
    }

    #[test]
    fn rejects_wrong_ec_coord_length() {
        let jwk: Jwk = serde_json::from_value(json!({
            "kty":"EC","crv":"P-256",
            "x": URL_SAFE_NO_PAD.encode([1u8; 10]),
            "y": URL_SAFE_NO_PAD.encode([2u8; 10])
        }))
        .unwrap();
        assert!(jwk_to_pem(&jwk).is_err());
    }

    // ---- selection ----
    #[test]
    fn select_prefers_kid_match() {
        let jwks = Jwks {
            keys: vec![
                Jwk {
                    kty: "EC".into(),
                    kid: Some("a".into()),
                    alg: None,
                    crv: None,
                    n: None,
                    e: None,
                    x: None,
                    y: None,
                    use_: None,
                },
                Jwk {
                    kty: "EC".into(),
                    kid: Some("b".into()),
                    alg: None,
                    crv: None,
                    n: None,
                    e: None,
                    x: None,
                    y: None,
                    use_: None,
                },
            ],
        };
        assert_eq!(jwks.select(Some("b")).unwrap().kid.as_deref(), Some("b"));
        assert!(
            jwks.select(Some("zzz")).is_none(),
            "no kid match + multiple keys → ambiguous → None"
        );
    }

    #[test]
    fn select_single_key_when_no_kid() {
        let jwks = Jwks {
            keys: vec![Jwk {
                kty: "EC".into(),
                kid: Some("only".into()),
                alg: None,
                crv: None,
                n: None,
                e: None,
                x: None,
                y: None,
                use_: None,
            }],
        };
        assert_eq!(jwks.select(None).unwrap().kid.as_deref(), Some("only"));
    }

    #[test]
    fn select_skips_enc_keys() {
        let jwks = Jwks {
            keys: vec![
                Jwk {
                    kty: "RSA".into(),
                    kid: Some("enc".into()),
                    alg: None,
                    crv: None,
                    n: None,
                    e: None,
                    x: None,
                    y: None,
                    use_: Some("enc".into()),
                },
                Jwk {
                    kty: "RSA".into(),
                    kid: Some("sig".into()),
                    alg: None,
                    crv: None,
                    n: None,
                    e: None,
                    x: None,
                    y: None,
                    use_: Some("sig".into()),
                },
            ],
        };
        // no kid → should pick the single non-enc key
        assert_eq!(jwks.select(None).unwrap().kid.as_deref(), Some("sig"));
    }

    fn stub_jwk(kid: &str) -> Jwk {
        Jwk {
            kty: "EC".into(),
            kid: Some(kid.into()),
            alg: None,
            crv: None,
            n: None,
            e: None,
            x: None,
            y: None,
            use_: None,
        }
    }

    /// Issue #8: kid presented but not found in set → must return None (no single-key fallback).
    #[test]
    fn select_kid_mismatch_in_single_key_set_returns_none() {
        let jwks = Jwks {
            keys: vec![stub_jwk("a")],
        };
        assert!(
            jwks.select(Some("b")).is_none(),
            "kid='b' not in set that only has kid='a' → must be None"
        );
    }

    /// Issue #8: no kid in token + single key in set → single-key fallback still works.
    #[test]
    fn select_no_kid_single_key_set_returns_key() {
        let jwks = Jwks {
            keys: vec![stub_jwk("a")],
        };
        assert_eq!(
            jwks.select(None).unwrap().kid.as_deref(),
            Some("a"),
            "no kid + single key → must return that key"
        );
    }

    /// Issue #8: kid presented, matches one of multiple keys → correct key returned.
    #[test]
    fn select_kid_match_in_multi_key_set_returns_correct_key() {
        let jwks = Jwks {
            keys: vec![stub_jwk("a"), stub_jwk("b")],
        };
        assert_eq!(
            jwks.select(Some("a")).unwrap().kid.as_deref(),
            Some("a"),
            "kid='a' must resolve to the 'a' key"
        );
    }
}
