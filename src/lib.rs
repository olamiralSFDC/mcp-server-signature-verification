// MCP Server Signature Verification Policy  — MuleSoft Omni Gateway
//
// Verifies a compact JWS, presented by an MCP server (or external party), that asserts the
// party's identity and integrity. The signature must be valid, in-date, and produced by a key
// belonging to a configured TRUSTED PUBLISHER. Anything unsigned / tampered / untrusted /
// expired is rejected (fail-closed) when enforcement = "enforce"; in "observe" mode the
// violation is logged but the flow continues (for rollout/soak).
//
// Phase is configurable: verifyRequest and/or verifyResponse (at least one required). This lets
// the same policy act as an inbound policy (verify what the request carries) or an outbound
// policy (verify the upstream MCP server's response).
//
// KEY SOURCE is per-publisher (set exactly one):
//   * Mode A — publicKeyPem: a pinned SPKI PEM. Offline, no egress.
//   * Mode B — jwksUrl: a JWKS endpoint. Keys are fetched over HTTP, cached (with a freshness
//              window), selected by kid, and converted JWK->PEM (see jwk.rs) before verification.
// Both modes converge on the same pure crypto core (verify_with_pem), so signature / temporal /
// publisher-claim checks are identical regardless of where the key came from.
//
// Mode C (platform secret/vault) is the next planned source and layers onto resolve_key().

mod generated;
mod jwk;
mod rfc9421;

use std::rc::Rc;
use std::time::Duration;

use anyhow::{anyhow, Result};

use pdk::cache::{Cache, CacheBuilder};
use pdk::hl::*;
use pdk::logger;

use pdk_jwt_lib::api::model::{SigningAlgorithm, SigningKeyLength};
use pdk_jwt_lib::api::{JWTClaimsParser, SignatureValidator};

use crate::generated::config::Config;
use crate::jwk::Jwks;

/// HTTP timeout for a JWKS fetch (Mode B).
const JWKS_TIMEOUT_MS: u64 = 5000;
/// Cache id for the shared JWKS document cache.
const JWKS_CACHE_ID: &str = "mcp-jwks";
/// RFC 9421 field names.
const SIG_INPUT_HEADER: &str = "signature-input";
const SIG_HEADER: &str = "signature";

/// Outcome of a verification attempt, kept explicit so logging and enforcement
/// can report a precise reason code.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// Signature valid, in-date, trusted publisher. Carries the resolved publisher name.
    Trusted(String),
    /// A specific, named failure reason (code, human-readable detail).
    Rejected(&'static str, String),
}

/// Where a trusted publisher's verifying key comes from (resolved from config, per-publisher).
/// (No PartialEq: the Jwks variant wraps a PDK Service, which is not comparable.)
#[derive(Clone)]
enum KeySource {
    /// Mode A — a pinned SPKI PEM public key.
    Pinned(String),
    /// Mode B — a JWKS endpoint, provisioned as a PDK Service (Envoy cluster auto-created at init
    /// from the `format: service` config field). Keys are fetched + selected by kid at verify time.
    Jwks(Service),
}

/// A trusted publisher after config resolution.
#[derive(Clone)]
struct TrustedPublisher {
    name: String,
    kid: Option<String>,
    alg: Option<String>,
    source: KeySource,
}

/// Which signature mechanism the policy verifies.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mechanism {
    /// RFC 9421 HTTP Message Signatures (Signature-Input / Signature fields). Standards-conformant.
    Rfc9421,
    /// Compact JWS carried in signatureHeader. Fallback.
    Jws,
    /// Prefer RFC 9421 if its fields are present, else the JWS header.
    Auto,
}

/// Which HTTP exchange phase is being verified — determines built-in minimum covered components.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Request,
    Response,
}

/// Effective settings resolved once from Config (defaults applied), so the hot path is cheap.
struct Settings {
    mechanism: Mechanism,
    verify_request: bool,
    verify_response: bool,
    signature_header: String,
    allowed_algorithms: Vec<String>,
    required_publisher_claim: String,
    trusted: Vec<TrustedPublisher>,
    enforce: bool,
    reject_status: u32,
    /// Mode B: freshness window (seconds) for a cached JWKS document.
    jwks_ttl_secs: i64,
    /// Mode B: if a refetch fails but a stale copy is cached, use it rather than fail.
    jwks_serve_stale: bool,
    /// RFC 9421 minimum covered components per phase. When empty the per-phase built-in
    /// minimums apply: ["@method","@path"] for requests, ["@status"] for responses.
    required_components: Vec<String>,
}

impl Settings {
    fn from(config: &Config) -> Result<Self> {
        let verify_request = config.verify_request.unwrap_or(false);
        let verify_response = config.verify_response.unwrap_or(true);
        if !verify_request && !verify_response {
            return Err(anyhow!(
                "Invalid configuration: at least one of verifyRequest / verifyResponse must be true"
            ));
        }
        // Resolve each array publisher's key source, enforcing exactly-one-of (pem XOR jwksUrl).
        let array = config.trusted_publishers.clone().unwrap_or_default();
        let mut trusted = Vec::with_capacity(array.len() + 1);
        for (i, p) in array.iter().enumerate() {
            let pem = p.public_key_pem.as_deref().filter(|s| !s.trim().is_empty());
            let svc = p.jwks_url.clone();
            let source = match (pem, svc) {
                (Some(pem), None) => KeySource::Pinned(pem.to_string()),
                (None, Some(svc)) => KeySource::Jwks(svc),
                (Some(_), Some(_)) => {
                    return Err(anyhow!(
                        "trustedPublishers[{i}] '{}': set exactly ONE of publicKeyPem / jwksUrl, not both",
                        p.name
                    ))
                }
                (None, None) => {
                    return Err(anyhow!(
                        "trustedPublishers[{i}] '{}': must set either publicKeyPem or jwksUrl",
                        p.name
                    ))
                }
            };
            trusted.push(TrustedPublisher {
                name: p.name.clone(),
                kid: p.kid.clone(),
                alg: p.alg.clone(),
                source,
            });
        }
        // Mode C: merge in the vault-bound publisher from the top-level sensitive field, if set.
        // (Top-level so API Manager can bind it to Anypoint Secrets Manager / an external vault.)
        if let Some(pem) =
            config.vault_publisher_key_pem.as_deref().filter(|s| !s.trim().is_empty())
        {
            let name = config.vault_publisher_name.clone().ok_or_else(|| {
                anyhow!("vaultPublisherKeyPem is set but vaultPublisherName is missing")
            })?;
            trusted.push(TrustedPublisher {
                name,
                kid: config.vault_publisher_kid.clone(),
                alg: config.vault_publisher_alg.clone(),
                source: KeySource::Pinned(pem.to_string()),
            });
        }
        if trusted.is_empty() {
            return Err(anyhow!(
                "Invalid configuration: provide at least one trustedPublishers entry or a vaultPublisherKeyPem"
            ));
        }
        let enforce = match config.enforcement.as_deref().unwrap_or("enforce") {
            "enforce" => true,
            "observe" => false,
            other => return Err(anyhow!("Invalid enforcement value: {other}")),
        };
        let mechanism = match config.mechanism.as_deref().unwrap_or("rfc9421") {
            "rfc9421" => Mechanism::Rfc9421,
            "jws" => Mechanism::Jws,
            "auto" => Mechanism::Auto,
            other => return Err(anyhow!("Invalid mechanism value: {other}")),
        };
        let reject_status = config.reject_status_code.unwrap_or(403) as u32;
        if reject_status < 400 || reject_status > 599 {
            return Err(anyhow!(
                "rejectStatusCode must be between 400 and 599, got {}",
                reject_status
            ));
        }
        Ok(Settings {
            mechanism,
            verify_request,
            verify_response,
            signature_header: config
                .signature_header
                .clone()
                .unwrap_or_else(|| "X-MCP-Server-Signature".to_string()),
            allowed_algorithms: config.allowed_algorithms.clone().unwrap_or_else(|| {
                vec![
                    "ecdsa-p256-sha256".into(),
                    "ecdsa-p384-sha384".into(),
                    "rsa-pss-sha512".into(),
                    "ES256".into(),
                    "RS256".into(),
                ]
            }),
            required_publisher_claim: config
                .required_publisher_claim
                .clone()
                .unwrap_or_else(|| "publisher".to_string()),
            trusted,
            enforce,
            reject_status,
            jwks_ttl_secs: config.jwks_cache_ttl_seconds.unwrap_or(3600),
            jwks_serve_stale: config.jwks_serve_stale_on_error.unwrap_or(false),
            required_components: config.required_components.clone().unwrap_or_default(),
        })
    }
}

/// Map a JWS "alg" string to the pdk-jwt-lib (algorithm, key-length) pair.
/// pdk-jwt-lib validators support RSA (256/384/512) and ECDSA (256/384).
fn alg_to_signing(alg: &str) -> Option<(SigningAlgorithm, SigningKeyLength)> {
    match alg {
        "ES256" => Some((SigningAlgorithm::Es, SigningKeyLength::Len256)),
        "ES384" => Some((SigningAlgorithm::Es, SigningKeyLength::Len384)),
        "RS256" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len256)),
        "RS384" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len384)),
        "RS512" => Some((SigningAlgorithm::Rsa, SigningKeyLength::Len512)),
        _ => None,
    }
}

/// Parsed, allowlist-checked JWS header facts needed to pick a key and a validator.
struct Parsed {
    alg: String,
    sig_alg: SigningAlgorithm,
    key_len: SigningKeyLength,
    kid: Option<String>,
}

/// Parse the (untrusted) JWS header and enforce the algorithm allowlist (anti-downgrade).
/// Pure; returns the parsed facts or the Verdict to reject with.
fn parse_header(token: &str, s: &Settings) -> std::result::Result<Parsed, Verdict> {
    let headers = JWTClaimsParser::parse_headers(token.to_string())
        .map_err(|e| Verdict::Rejected("malformed_jws", format!("header parse failed: {e:?}")))?;
    let alg = headers.get("alg").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    if alg.is_empty() {
        return Err(Verdict::Rejected("missing_alg", "JWS header has no 'alg'".to_string()));
    }
    if !s.allowed_algorithms.iter().any(|a| a == &alg) {
        return Err(Verdict::Rejected("alg_not_allowed", format!("alg '{alg}' not in allowlist")));
    }
    let (sig_alg, key_len) = alg_to_signing(&alg).ok_or_else(|| {
        Verdict::Rejected(
            "alg_unsupported",
            format!("alg '{alg}' not supported by the signature validator"),
        )
    })?;
    let kid = headers.get("kid").and_then(|v| v.as_str()).map(String::from);
    Ok(Parsed { alg, sig_alg, key_len, kid })
}

/// Candidate trusted publishers for a presented signature, by kid + alg. Mechanism-agnostic:
/// used by both the JWS and RFC 9421 paths. Prefer an exact kid match; else any publisher whose
/// configured alg matches (or is unspecified). Signature verification is the real gate.
fn candidates<'a>(kid: Option<&str>, alg: &str, s: &'a Settings) -> Vec<&'a TrustedPublisher> {
    s.trusted
        .iter()
        .filter(|t| match (kid, &t.kid) {
            (Some(tok_kid), Some(cfg_kid)) => tok_kid == cfg_kid,
            _ => t.alg.as_deref().map(|a| a == alg).unwrap_or(true),
        })
        .collect()
}

/// Resolve ONE candidate publisher's verifying key to a PEM, honoring its key source:
/// Mode A (pinned PEM), Mode B (JWKS fetch+cache+convert). Shared by both mechanisms so key
/// sourcing lives in exactly one place. Returns Err((reason_code, detail)) on a resolution failure.
async fn resolve_pem(
    c: &TrustedPublisher,
    kid: Option<&str>,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
    now: i64,
) -> std::result::Result<String, (&'static str, String)> {
    match &c.source {
        KeySource::Pinned(pem) => Ok(pem.clone()),
        KeySource::Jwks(service) => resolve_jwks_pem(service, kid, s, http, cache, now).await,
    }
}

/// Result of verifying a token against ONE resolved PEM key.
enum KeyOutcome {
    /// Signature valid, in-date, publisher claim bound. Carries the publisher name.
    Trusted(String),
    /// The right key, but a definitive policy failure (temporal / publisher claim) — stop.
    Reject(&'static str, String),
    /// Signature did not verify with this key — try the next candidate.
    TryNext(Option<String>),
}

/// Pure crypto core shared by Mode A and Mode B: verify a token against a single PEM,
/// then check temporal validity and bind the publisher claim to the key owner.
/// `now` is injected so temporal checks are deterministic in tests.
fn verify_with_pem(
    token: &str,
    p: &Parsed,
    pem: &str,
    pub_name: &str,
    s: &Settings,
    now: i64,
) -> KeyOutcome {
    let validator = match SignatureValidator::new(p.sig_alg, p.key_len, pem.to_string()) {
        Ok(v) => v,
        Err(e) => return KeyOutcome::TryNext(Some(format!("{e:?}"))),
    };
    match validator.validate(token.to_string()) {
        Ok(claims) => {
            // Temporal validity (validators check the signature only).
            if let Some(exp) = claims.expiration() {
                if now >= exp.timestamp() {
                    return KeyOutcome::Reject("expired", format!("exp={}", exp.timestamp()));
                }
            }
            if let Some(nbf) = claims.not_before() {
                if now < nbf.timestamp() {
                    return KeyOutcome::Reject("not_yet_valid", format!("nbf={}", nbf.timestamp()));
                }
            }
            // Publisher-claim binds the signed assertion to the trusted identity.
            let claimed: Option<String> = claims.get_claim(&s.required_publisher_claim);
            match claimed {
                Some(name) if name == pub_name => KeyOutcome::Trusted(pub_name.to_string()),
                Some(name) => KeyOutcome::Reject(
                    "publisher_mismatch",
                    format!("claim '{name}' != key owner '{pub_name}'"),
                ),
                None => KeyOutcome::Reject(
                    "missing_publisher_claim",
                    format!("no '{}' claim in signed payload", s.required_publisher_claim),
                ),
            }
        }
        Err(e) => KeyOutcome::TryNext(Some(format!("{e:?}"))),
    }
}

/// Pure, synchronous verification over PINNED keys only (Mode A). This is the fully-offline
/// crypto path, exercised directly by the unit tests; the runtime always goes through
/// verify_token_async (which handles both pinned and JWKS and delegates pinned logic here).
#[cfg_attr(not(test), allow(dead_code))]
fn verify_token(token: &str, s: &Settings, now: i64) -> Verdict {
    let p = match parse_header(token, s) {
        Ok(p) => p,
        Err(v) => return v,
    };
    let cands = candidates(p.kid.as_deref(), &p.alg, s);
    if cands.is_empty() {
        return Verdict::Rejected(
            "no_trusted_publisher",
            format!("no trusted publisher matches kid={:?} alg={}", p.kid, p.alg),
        );
    }
    let mut last: Option<String> = None;
    for c in cands {
        let pem = match &c.source {
            KeySource::Pinned(pem) => pem.clone(),
            KeySource::Jwks(_) => continue,
        };
        match verify_with_pem(token, &p, &pem, &c.name, s, now) {
            KeyOutcome::Trusted(n) => return Verdict::Trusted(n),
            KeyOutcome::Reject(code, d) => return Verdict::Rejected(code, d),
            KeyOutcome::TryNext(e) => last = e,
        }
    }
    Verdict::Rejected(
        "invalid_signature",
        format!("no trusted key verified the signature ({last:?})"),
    )
}

// ---- Mode B: JWKS cache envelope (freshness managed by us, so serve-stale is possible) ----
//
// The PDK TTL cache deletes an entry on read-after-expiry, so it can't return a stale value for
// serve-stale-on-error. We therefore use the cache as a plain KV and frame each value as
// [8-byte big-endian expiry unix-seconds][raw JWKS body].

fn encode_entry(exp_at: i64, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + body.len());
    v.extend_from_slice(&exp_at.to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn decode_entry(raw: &[u8]) -> Option<(i64, &[u8])> {
    if raw.len() < 8 {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[..8]);
    Some((i64::from_be_bytes(b), &raw[8..]))
}

/// Fetch a JWKS document over HTTP from a PDK-provisioned Service. The Envoy cluster for this
/// Service is auto-created at init (the `format: service` config field → generated service_create),
/// so the dispatch resolves — unlike a hand-built Service, which Flex rejects with BadArgument.
async fn fetch_jwks(
    service: &Service,
    http: &HttpClient,
    timeout_ms: u64,
) -> std::result::Result<Vec<u8>, String> {
    let resp = http
        .request(service)
        .headers(vec![("Accept", "application/json")])
        .timeout(Duration::from_millis(timeout_ms))
        .get()
        .await
        .map_err(|e| format!("JWKS GET failed: {e:?}"))?;
    let status = resp.status_code();
    if status != 200 {
        return Err(format!("JWKS endpoint returned HTTP {status}"));
    }
    Ok(resp.body().to_vec())
}

/// Resolve a publisher's verifying key (as PEM) from its JWKS endpoint: cache-first with a
/// freshness window; refetch on miss/stale; on refetch failure optionally serve stale keys.
/// Then select the JWK by kid and convert it to SPKI PEM.
/// Inner implementation of JWKS body resolution, parameterised on the fetch side-effect so the
/// cache-correctness invariants (parse BEFORE cache write; stale fallback on parse failure) can
/// be tested without the PDK Wasm host.
///
/// `fetch_fn` is an async closure `() -> Result<Vec<u8>, String>` that performs the actual HTTP
/// call; at runtime it delegates to `fetch_jwks`; in unit tests it is replaced by a closure that
/// calls a local `httpmock` server.
async fn resolve_jwks_body<F, Fut>(
    cache_key: &str,
    s: &Settings,
    cache: &dyn Cache,
    now: i64,
    fetch_fn: F,
) -> std::result::Result<Vec<u8>, (&'static str, String)>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<u8>, String>>,
{
    let raw = cache.get(cache_key);
    let decoded = raw.as_deref().and_then(decode_entry);
    let fresh = decoded.as_ref().and_then(
        |(exp, body)| {
            if now < *exp {
                Some(body.to_vec())
            } else {
                None
            }
        },
    );

    if let Some(body) = fresh {
        return Ok(body);
    }

    // Cache miss or stale entry — fetch from the endpoint.
    match fetch_fn().await {
        Ok(bytes) => {
            // Parse BEFORE caching: a malformed 200 response must NOT pollute the cache.
            // If parsing fails we fall through to the stale-serve path (or fail-closed),
            // exactly as we would for a network error.
            match Jwks::parse(&bytes) {
                Ok(_) => {
                    let _ = cache.save(cache_key, encode_entry(now + s.jwks_ttl_secs, &bytes));
                    Ok(bytes)
                }
                Err(parse_err) => match decoded {
                    Some((_, stale)) if s.jwks_serve_stale => {
                        logger::warn!(
                            "JWKS response from '{cache_key}' is not valid JWKS \
                             (parse error: {parse_err}); serving STALE cached keys"
                        );
                        Ok(stale.to_vec())
                    }
                    _ => Err(("jwks_parse_failed", parse_err)),
                },
            }
        }
        Err(fetch_err) => match decoded {
            Some((_, stale)) if s.jwks_serve_stale => {
                logger::warn!(
                    "JWKS refetch failed for '{cache_key}'; serving STALE cached keys: {fetch_err}"
                );
                Ok(stale.to_vec())
            }
            _ => Err(("jwks_fetch_failed", fetch_err)),
        },
    }
}

/// Resolve a publisher's verifying key (as PEM) from its JWKS endpoint: cache-first with a
/// freshness window; refetch on miss/stale; on refetch failure optionally serve stale keys.
/// Parse is verified BEFORE the fetched body is written to cache so a malformed 200 response
/// never evicts a previously good cached entry. Then select the JWK by kid and convert to PEM.
async fn resolve_jwks_pem(
    service: &Service,
    kid: Option<&str>,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
    now: i64,
) -> std::result::Result<String, (&'static str, String)> {
    let cache_key = service.uri().to_string();
    let body =
        resolve_jwks_body(&cache_key, s, cache, now, || fetch_jwks(service, http, JWKS_TIMEOUT_MS))
            .await?;

    let jwks = Jwks::parse(&body).map_err(|e| ("jwks_parse_failed", e))?;
    let key = jwks
        .select(kid)
        .ok_or_else(|| ("jwks_no_matching_key", format!("no usable JWK for kid={kid:?}")))?;
    jwk::jwk_to_pem(key).map_err(|e| ("jwk_convert_failed", e))
}

/// JWS-in-header mechanism (fallback): verify a compact JWS presented in the signature header.
/// Supports all key sources (pinned / JWKS) via the shared resolve_pem.
async fn verify_jws_async(
    token: &str,
    s: &Settings,
    now: i64,
    http: &HttpClient,
    cache: &dyn Cache,
) -> Verdict {
    let p = match parse_header(token, s) {
        Ok(p) => p,
        Err(v) => return v,
    };
    let cands = candidates(p.kid.as_deref(), &p.alg, s);
    if cands.is_empty() {
        return Verdict::Rejected(
            "no_trusted_publisher",
            format!("no trusted publisher matches kid={:?} alg={}", p.kid, p.alg),
        );
    }
    // Track the most specific failure seen, so the final verdict reports the real reason
    // (e.g. a JWKS fetch/convert failure) instead of a generic "invalid_signature".
    let mut last: (&'static str, String) =
        ("invalid_signature", "no candidate verified".to_string());
    for c in cands {
        let pem = match resolve_pem(c, p.kid.as_deref(), s, http, cache, now).await {
            Ok(pem) => pem,
            Err((code, detail)) => {
                logger::warn!("key resolution failed for '{}' [{code}]: {detail}", c.name);
                last = (code, detail);
                continue;
            }
        };
        match verify_with_pem(token, &p, &pem, &c.name, s, now) {
            KeyOutcome::Trusted(n) => return Verdict::Trusted(n),
            KeyOutcome::Reject(code, d) => return Verdict::Rejected(code, d),
            KeyOutcome::TryNext(e) => {
                last = ("invalid_signature", format!("signature did not verify ({e:?})"))
            }
        }
    }
    Verdict::Rejected(last.0, last.1)
}

/// Built-in per-phase minimum covered components when none are configured.
fn default_required_components(phase: Phase) -> &'static [&'static str] {
    match phase {
        Phase::Request => &["@method", "@path"],
        Phase::Response => &["@status"],
    }
}

/// Check that the parsed RFC 9421 covered-component list satisfies the minimum required set.
///
/// When `s.required_components` is non-empty it is used as-is. When empty the per-phase built-in
/// minimums apply:
///   • Request  → `["@method", "@path"]`
///   • Response → `["@status"]`
///
/// Returns `Ok(())` when all required components are present, or `Err(Verdict::Rejected(...))`
/// with the `missing_required_component` reason code for the first missing entry.
fn check_required_components(
    covered: &[String],
    phase: Phase,
    s: &Settings,
) -> std::result::Result<(), Verdict> {
    if !s.required_components.is_empty() {
        for req in &s.required_components {
            if !covered.iter().any(|c| c == req) {
                return Err(Verdict::Rejected(
                    "missing_required_component",
                    format!("signature does not cover required component: {req}"),
                ));
            }
        }
    } else {
        for req in default_required_components(phase) {
            if !covered.iter().any(|c| c.as_str() == *req) {
                return Err(Verdict::Rejected(
                    "missing_required_component",
                    format!("signature does not cover required component: {req}"),
                ));
            }
        }
    }
    Ok(())
}

/// RFC 9421 mechanism (primary): verify an HTTP Message Signature presented via the
/// `Signature-Input` + `Signature` fields. `sig_input`/`signature` are the raw field values;
/// `ctx` carries the HTTP components (supplied by the filter). Reuses the shared trust model
/// (candidates by kid+alg) and key sourcing (resolve_pem: pinned / JWKS) — only the wire format
/// and the raw verify differ from the JWS path.
async fn verify_rfc9421_async(
    sig_input: &str,
    signature: &str,
    ctx: &rfc9421::MessageCtx<'_>,
    phase: Phase,
    s: &Settings,
    now: i64,
    http: &HttpClient,
    cache: &dyn Cache,
) -> Verdict {
    let sig = match rfc9421::parse(sig_input, signature, None) {
        Ok(s) => s,
        Err(e) => return Verdict::Rejected("malformed_signature", format!("{e:?}")),
    };
    // Minimum covered-component check (RFC 9421 §7.2 / issue #3).
    if let Err(v) = check_required_components(&sig.covered, phase, s) {
        return v;
    }
    // Algorithm: taken from the alg param, enforced against the policy allowlist (anti-downgrade).
    let alg_str = match &sig.alg {
        Some(a) => a.clone(),
        None => {
            return Verdict::Rejected("missing_alg", "Signature-Input has no 'alg'".to_string())
        }
    };
    if !s.allowed_algorithms.iter().any(|a| a == &alg_str) {
        return Verdict::Rejected("alg_not_allowed", format!("alg '{alg_str}' not in allowlist"));
    }
    let alg = match rfc9421::alg_from_str(&alg_str) {
        Some(a) => a,
        None => {
            return Verdict::Rejected("alg_unsupported", format!("alg '{alg_str}' unsupported"))
        }
    };
    // Temporal: created not in the future (allow small skew handled by exp side), expires not past.
    if let Some(exp) = sig.expires {
        if now >= exp {
            return Verdict::Rejected("expired", format!("expires={exp}"));
        }
    }
    if let Some(created) = sig.created {
        if created > now + 300 {
            return Verdict::Rejected("not_yet_valid", format!("created={created} in the future"));
        }
    }
    // Reconstruct the signature base once (same for every candidate key).
    let base = match rfc9421::signature_base(&sig, ctx) {
        Ok(b) => b,
        Err(e) => return Verdict::Rejected("signature_base_failed", format!("{e:?}")),
    };

    let cands = candidates(sig.keyid.as_deref(), &alg_str, s);
    if cands.is_empty() {
        return Verdict::Rejected(
            "no_trusted_publisher",
            format!("no trusted publisher matches kid={:?} alg={alg_str}", sig.keyid),
        );
    }
    let mut last: (&'static str, String) =
        ("invalid_signature", "no candidate verified".to_string());
    for c in cands {
        let pem = match resolve_pem(c, sig.keyid.as_deref(), s, http, cache, now).await {
            Ok(pem) => pem,
            Err((code, detail)) => {
                logger::warn!("key resolution failed for '{}' [{code}]: {detail}", c.name);
                last = (code, detail);
                continue;
            }
        };
        match rfc9421::verify(alg, &pem, base.as_bytes(), &sig.signature) {
            Ok(()) => return Verdict::Trusted(c.name.clone()),
            Err(e) => last = ("invalid_signature", format!("9421 verify failed ({e})")),
        }
    }
    Verdict::Rejected(last.0, last.1)
}

/// Current unix time (seconds), read from the host wall-clock.
fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Turn a verdict into an enforcement decision + log line. Pure, so it is unit-testable.
/// Returns Some((reason_code, detail)) when the exchange must be REJECTED (enforce mode), else None.
fn decide(verdict: Verdict, phase: &str, enforce: bool) -> Option<(&'static str, String)> {
    match verdict {
        Verdict::Trusted(pubname) => {
            logger::info!("MCP signature OK on {phase}: trusted publisher '{pubname}'");
            None
        }
        Verdict::Rejected(code, detail) => {
            if enforce {
                logger::warn!("MCP signature REJECTED on {phase} [{code}]: {detail}");
                Some((code, detail))
            } else {
                logger::warn!("MCP signature VIOLATION (observe) on {phase} [{code}]: {detail}");
                None
            }
        }
    }
}

/// The signature material read off a message, plus a MessageCtx for the RFC 9421 path.
struct Presented<'a> {
    jws: Option<String>,
    sig_input: Option<String>,
    signature: Option<String>,
    ctx: rfc9421::MessageCtx<'a>,
}

/// Verify presented signature material per the configured mechanism, then decide (enforce/observe).
/// Shared by both filters; the phase-specific MessageCtx is built by the caller.
async fn evaluate_async(
    p: Presented<'_>,
    phase: &str,
    phase_enum: Phase,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
) -> Option<(&'static str, String)> {
    let has_9421 = p.sig_input.as_deref().is_some_and(|v| !v.is_empty())
        && p.signature.as_deref().is_some_and(|v| !v.is_empty());
    let has_jws = p.jws.as_deref().is_some_and(|v| !v.is_empty());

    let verdict = match s.mechanism {
        Mechanism::Rfc9421 => {
            if has_9421 {
                verify_rfc9421_async(
                    p.sig_input.as_deref().unwrap(),
                    p.signature.as_deref().unwrap(),
                    &p.ctx,
                    phase_enum,
                    s,
                    now_unix(),
                    http,
                    cache,
                )
                .await
            } else {
                Verdict::Rejected(
                    "signature_absent",
                    format!("no Signature-Input/Signature on {phase}"),
                )
            }
        }
        Mechanism::Jws => match &p.jws {
            Some(tok) if !tok.is_empty() => verify_jws_async(tok, s, now_unix(), http, cache).await,
            _ => Verdict::Rejected(
                "signature_absent",
                format!("no '{}' header on {phase}", s.signature_header),
            ),
        },
        Mechanism::Auto => {
            if has_9421 {
                verify_rfc9421_async(
                    p.sig_input.as_deref().unwrap(),
                    p.signature.as_deref().unwrap(),
                    &p.ctx,
                    phase_enum,
                    s,
                    now_unix(),
                    http,
                    cache,
                )
                .await
            } else if has_jws {
                verify_jws_async(p.jws.as_deref().unwrap(), s, now_unix(), http, cache).await
            } else {
                Verdict::Rejected(
                    "signature_absent",
                    format!("no RFC 9421 fields and no '{}' header on {phase}", s.signature_header),
                )
            }
        }
    };
    decide(verdict, phase, s.enforce)
}

fn deny_body(code: &str) -> String {
    format!("{{\"error\":\"mcp_server_signature_verification_failed\",\"reason\":\"{code}\"}}")
}

async fn request_filter(
    rs: RequestState,
    s: &Settings,
    http: &HttpClient,
    cache: &dyn Cache,
) -> Flow<()> {
    if !s.verify_request {
        return Flow::Continue(());
    }
    let hs = rs.into_headers_state().await;
    // Extract HTTP components for the RFC 9421 signature base. @path from the handler includes the
    // query; split it so @path and @query are reconstructed per the RFC.
    let method = hs.method();
    let scheme = hs.scheme();
    let authority = hs.authority();
    let raw_path = hs.path();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(format!("?{q}"))),
        None => (raw_path.clone(), None),
    };
    let jws = hs.handler().header(&s.signature_header);
    let sig_input = hs.handler().header(SIG_INPUT_HEADER);
    let signature = hs.handler().header(SIG_HEADER);
    let hdr = |name: &str| hs.handler().header(name);
    let ctx = rfc9421::MessageCtx {
        method: &method,
        authority: &authority,
        scheme: &scheme,
        path: &path,
        query: query.as_deref(),
        status: None,
        headers: &hdr,
    };
    let presented = Presented { jws, sig_input, signature, ctx };
    match evaluate_async(presented, "request", Phase::Request, s, http, cache).await {
        // Detail is logged (logger::warn in decide), never returned to the caller — avoid
        // leaking internal verification detail across the trust boundary.
        Some((code, _detail)) => Flow::Break(
            Response::new(s.reject_status)
                .with_headers(vec![("Content-Type".to_string(), "application/json".to_string())])
                .with_body(deny_body(code)),
        ),
        None => Flow::Continue(()),
    }
}

async fn response_filter(rs: ResponseState, s: &Settings, http: &HttpClient, cache: &dyn Cache) {
    if !s.verify_response {
        return;
    }
    let hs = rs.into_headers_state().await;
    let status = hs.status_code() as u16;
    let jws = hs.handler().header(&s.signature_header);
    let sig_input = hs.handler().header(SIG_INPUT_HEADER);
    let signature = hs.handler().header(SIG_HEADER);
    let hdr = |name: &str| hs.handler().header(name);
    // On the response phase only @status and fields are available (no request-target components).
    let ctx = rfc9421::MessageCtx {
        method: "",
        authority: "",
        scheme: "",
        path: "",
        query: None,
        status: Some(status),
        headers: &hdr,
    };
    let presented = Presented { jws, sig_input, signature, ctx };
    if let Some((code, _detail)) =
        evaluate_async(presented, "response", Phase::Response, s, http, cache).await
    {
        hs.send_response(
            Response::new(s.reject_status)
                .with_headers(vec![("Content-Type".to_string(), "application/json".to_string())])
                .with_body(deny_body(code)),
        );
    }
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    cache_builder: CacheBuilder,
    Configuration(bytes): Configuration,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes).map_err(|err| {
        anyhow!(
            "Failed to parse configuration '{}'. Cause: {}",
            String::from_utf8_lossy(&bytes),
            err
        )
    })?;
    // Fail closed at load time on invalid config (no phase, no publishers, bad key source/enum).
    let settings = Rc::new(Settings::from(&config)?);

    // Shared JWKS cache (Mode B). Built as a plain KV — we manage freshness via the entry
    // envelope, so no .ttl() here (the TTL cache can't return stale values for serve-stale).
    let cache: Rc<dyn Cache> = Rc::new(cache_builder.new(JWKS_CACHE_ID.to_string()).build());

    let (sreq, creq) = (settings.clone(), cache.clone());
    let (sres, cres) = (settings.clone(), cache.clone());
    let filter = on_request(move |rs, http: HttpClient| {
        let (s, c) = (sreq.clone(), creq.clone());
        async move { request_filter(rs, &s, &http, c.as_ref()).await }
    })
    .on_response(move |rs, http: HttpClient| {
        let (s, c) = (sres.clone(), cres.clone());
        async move { response_filter(rs, &s, &http, c.as_ref()).await }
    });

    launcher.launch(filter).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Unit tests for the pure verification core. These run natively (`cargo test`), signing real
    //! ES256 JWS fixtures with `JwtGenerator` and verifying them against pinned public keys — the
    //! same crypto path the policy uses at runtime. (JWKS fetch/convert is covered by jwk.rs unit
    //! tests and by the integration tests in tests/.)
    use super::*;
    use crate::generated::config::TrustedPublishers0Config;
    use pdk_jwt_lib::api::model::JWTClaims;
    use pdk_jwt_lib::api::JwtGenerator;
    use serde_json::Value;
    use std::collections::HashMap;

    const TRUSTED_PRIV: &str = include_str!("../tests/keys/trusted-ec-private-pkcs8.pem");
    const TRUSTED_PUB: &str = include_str!("../tests/keys/trusted-ec-public.pem");
    const UNTRUSTED_PRIV: &str = include_str!("../tests/keys/untrusted-ec-private-pkcs8.pem");

    const NOW: i64 = 1_800_000_000; // fixed "now" for deterministic temporal checks

    /// Build + sign an ES256 JWS with the given private key, publisher claim, and optional exp/nbf.
    fn sign(
        priv_key: &str,
        publisher: Option<&str>,
        kid: Option<&str>,
        exp: Option<i64>,
        nbf: Option<i64>,
    ) -> String {
        use chrono::TimeZone;
        let mut claims: HashMap<String, Value> = HashMap::new();
        if let Some(p) = publisher {
            claims.insert("publisher".to_string(), Value::String(p.to_string()));
        }
        let mut headers: HashMap<String, Value> = HashMap::new();
        headers.insert("alg".to_string(), Value::String("ES256".to_string()));
        if let Some(k) = kid {
            headers.insert("kid".to_string(), Value::String(k.to_string()));
        }
        let exp_dt = exp.map(|t| chrono::Utc.timestamp_opt(t, 0).unwrap());
        let nbf_dt = nbf.map(|t| chrono::Utc.timestamp_opt(t, 0).unwrap());
        let jwt_claims = JWTClaims::new(exp_dt, nbf_dt, None, claims, headers).unwrap();
        let gen = JwtGenerator::new(SigningAlgorithm::Es, SigningKeyLength::Len256, priv_key)
            .expect("generator");
        gen.jwt(jwt_claims).expect("sign")
    }

    /// A Settings fixture trusting one PINNED publisher ("acme-publisher"). JWS mechanism (ES256 tokens).
    fn settings() -> Settings {
        Settings {
            mechanism: Mechanism::Jws,
            verify_request: true,
            verify_response: true,
            signature_header: "X-MCP-Server-Signature".into(),
            allowed_algorithms: vec!["ES256".into(), "RS256".into()],
            required_publisher_claim: "publisher".into(),
            trusted: vec![TrustedPublisher {
                name: "acme-publisher".into(),
                kid: Some("pub-key-1".into()),
                alg: Some("ES256".into()),
                source: KeySource::Pinned(TRUSTED_PUB.to_string()),
            }],
            enforce: true,
            reject_status: 403,
            jwks_ttl_secs: 3600,
            jwks_serve_stale: false,
            required_components: vec![],
        }
    }

    /// Build a one-publisher Config (pinned PEM by default) for exercising Settings::from.
    fn cfg_one_pinned(vr: Option<bool>, vrr: Option<bool>) -> Config {
        Config {
            mechanism: None,
            allowed_algorithms: None,
            enforcement: None,
            jwks_cache_ttl_seconds: None,
            jwks_serve_stale_on_error: None,
            reject_status_code: None,
            required_components: None,
            required_publisher_claim: None,
            signature_header: None,
            trusted_publishers: Some(vec![TrustedPublishers0Config {
                name: "x".into(),
                jwks_url: None,
                kid: None,
                alg: None,
                public_key_pem: Some(TRUSTED_PUB.to_string()),
            }]),
            vault_publisher_name: None,
            vault_publisher_kid: None,
            vault_publisher_alg: None,
            vault_publisher_key_pem: None,
            verify_request: vr,
            verify_response: vrr,
        }
    }

    #[test]
    fn accepts_valid_trusted_signature() {
        let tok =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        assert_eq!(verify_token(&tok, &settings(), NOW), Verdict::Trusted("acme-publisher".into()));
    }

    #[test]
    fn rejects_untrusted_publisher_key() {
        let tok =
            sign(UNTRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "invalid_signature"),
            v => panic!("expected invalid_signature, got {:?}", v),
        }
    }

    /// Hardening: with MULTIPLE trusted publishers, the token's kid must select the right key —
    /// even when an untrusted publisher is listed first. (Multi-publisher is the real deployment.)
    #[test]
    fn multi_publisher_selects_correct_key_by_kid() {
        let mut s = settings();
        s.trusted = vec![
            TrustedPublisher {
                name: "evilcorp".into(),
                kid: Some("evil-1".into()),
                alg: Some("ES256".into()),
                source: KeySource::Pinned(
                    include_str!("../tests/keys/untrusted-ec-public.pem").into(),
                ),
            },
            TrustedPublisher {
                name: "acme-publisher".into(),
                kid: Some("pub-key-1".into()),
                alg: Some("ES256".into()),
                source: KeySource::Pinned(TRUSTED_PUB.into()),
            },
        ];
        let tok =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        assert_eq!(verify_token(&tok, &s, NOW), Verdict::Trusted("acme-publisher".into()));
    }

    /// Hardening: a token whose kid matches NO configured publisher is rejected (not silently
    /// falling back to trying every key, which would weaken the kid binding).
    #[test]
    fn unknown_kid_is_rejected() {
        let tok = sign(
            TRUSTED_PRIV,
            Some("acme-publisher"),
            Some("nonexistent-kid"),
            Some(NOW + 3600),
            None,
        );
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "no_trusted_publisher"),
            v => panic!("expected no_trusted_publisher, got {:?}", v),
        }
    }

    #[test]
    fn rejects_expired_token() {
        let tok =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW - 10), None);
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "expired"),
            v => panic!("expected expired, got {:?}", v),
        }
    }

    #[test]
    fn rejects_not_yet_valid_token() {
        let tok = sign(
            TRUSTED_PRIV,
            Some("acme-publisher"),
            Some("pub-key-1"),
            Some(NOW + 3600),
            Some(NOW + 100),
        );
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "not_yet_valid"),
            v => panic!("expected not_yet_valid, got {:?}", v),
        }
    }

    #[test]
    fn rejects_publisher_claim_mismatch() {
        let tok = sign(TRUSTED_PRIV, Some("evilcorp"), Some("pub-key-1"), Some(NOW + 3600), None);
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "publisher_mismatch"),
            v => panic!("expected publisher_mismatch, got {:?}", v),
        }
    }

    #[test]
    fn rejects_missing_publisher_claim() {
        let tok = sign(TRUSTED_PRIV, None, Some("pub-key-1"), Some(NOW + 3600), None);
        match verify_token(&tok, &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "missing_publisher_claim"),
            v => panic!("expected missing_publisher_claim, got {:?}", v),
        }
    }

    #[test]
    fn rejects_alg_not_allowed() {
        let mut s = settings();
        s.allowed_algorithms = vec!["RS256".into()]; // ES256 no longer allowed
        let tok =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        match verify_token(&tok, &s, NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "alg_not_allowed"),
            v => panic!("expected alg_not_allowed, got {:?}", v),
        }
    }

    #[test]
    fn rejects_malformed_jws() {
        match verify_token("not-a-jws", &settings(), NOW) {
            Verdict::Rejected(code, _) => assert_eq!(code, "malformed_jws"),
            v => panic!("expected malformed_jws, got {:?}", v),
        }
    }

    #[test]
    fn config_requires_a_phase() {
        assert!(Settings::from(&cfg_one_pinned(Some(false), Some(false))).is_err());
    }

    /// Build a PDK Service for tests (jwks_url is Option<Service> after `format: service` codegen).
    fn svc(url: &str) -> pdk::hl::Service {
        use std::str::FromStr;
        pdk::hl::Service::new("test-jwks-cluster", pdk::hl::Uri::from_str(url).unwrap())
    }

    #[test]
    fn config_rejects_both_key_sources() {
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers.as_mut().unwrap()[0].jwks_url =
            Some(svc("https://idp.example.com/jwks"));
        assert!(Settings::from(&c).is_err(), "pem + jwksUrl together must fail closed");
    }

    #[test]
    fn config_rejects_no_key_source() {
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers.as_mut().unwrap()[0].public_key_pem = None;
        assert!(Settings::from(&c).is_err(), "neither pem nor jwksUrl must fail closed");
    }

    #[test]
    fn config_accepts_jwks_source() {
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers.as_mut().unwrap()[0].public_key_pem = None;
        c.trusted_publishers.as_mut().unwrap()[0].jwks_url =
            Some(svc("https://idp.example.com/jwks"));
        let s = Settings::from(&c).expect("jwks-only publisher is valid");
        assert!(
            matches!(s.trusted[0].source, KeySource::Jwks(_)),
            "jwks-only publisher must resolve to a Jwks key source"
        );
    }

    /// Hardening: "publishers may mix sources freely" — a pinned publisher AND a JWKS publisher in
    /// ONE config must both resolve to their respective key sources.
    #[test]
    fn config_accepts_mixed_pinned_and_jwks() {
        let mut c = cfg_one_pinned(None, None); // first publisher = pinned PEM
        c.trusted_publishers.as_mut().unwrap().push(TrustedPublishers0Config {
            name: "okta".into(),
            jwks_url: Some(svc("https://okta.example.com/jwks")),
            kid: Some("okta-1".into()),
            alg: None,
            public_key_pem: None,
        });
        let s = Settings::from(&c).expect("mixed pinned + jwks is valid");
        assert!(matches!(s.trusted[0].source, KeySource::Pinned(_)), "first must be pinned");
        assert!(matches!(s.trusted[1].source, KeySource::Jwks(_)), "second must be jwks");
    }

    /// Mode C: a top-level vault-bound key (vaultPublisherKeyPem) is merged in as a trusted
    /// publisher. This is the field API Manager can bind to Anypoint Secrets Manager.
    #[test]
    fn config_accepts_vault_publisher_key() {
        // No array publishers at all — only the top-level vault key.
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers = None;
        c.vault_publisher_name = Some("acme-publisher".into());
        c.vault_publisher_kid = Some("pub-key-1".into());
        c.vault_publisher_alg = Some("ES256".into());
        c.vault_publisher_key_pem = Some(TRUSTED_PUB.to_string());
        let s = Settings::from(&c).expect("vault-only publisher is valid");
        assert_eq!(s.trusted.len(), 1);
        assert_eq!(s.trusted[0].name, "acme-publisher");
        assert!(matches!(s.trusted[0].source, KeySource::Pinned(_)));
        // A real signed token verifies against the vault-sourced key.
        let tok =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        assert_eq!(verify_token(&tok, &s, NOW), Verdict::Trusted("acme-publisher".into()));
    }

    #[test]
    fn config_vault_key_without_name_fails() {
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers = None;
        c.vault_publisher_key_pem = Some(TRUSTED_PUB.to_string()); // name missing
        assert!(Settings::from(&c).is_err(), "vault key without name must fail closed");
    }

    #[test]
    fn config_no_publisher_at_all_fails() {
        let mut c = cfg_one_pinned(None, None);
        c.trusted_publishers = None; // and no vault key
        assert!(Settings::from(&c).is_err(), "no array + no vault key must fail closed");
    }

    /// The 'auto' and 'rfc9421'/'jws'/observe mechanism strings must all resolve (config guard).
    #[test]
    fn config_resolves_all_mechanisms() {
        for (m, want) in
            [("rfc9421", Mechanism::Rfc9421), ("jws", Mechanism::Jws), ("auto", Mechanism::Auto)]
        {
            let mut c = cfg_one_pinned(None, None);
            c.mechanism = Some(m.into());
            assert_eq!(Settings::from(&c).unwrap().mechanism, want, "mechanism {m}");
        }
        // invalid mechanism must fail closed
        let mut bad = cfg_one_pinned(None, None);
        bad.mechanism = Some("sms".into());
        assert!(Settings::from(&bad).is_err(), "unknown mechanism must fail closed");
    }

    #[test]
    fn observe_mode_does_not_reject() {
        assert_eq!(
            decide(Verdict::Rejected("signature_absent", "x".into()), "request", false),
            None
        );
    }

    #[test]
    fn enforce_mode_rejects_with_code() {
        assert_eq!(
            decide(Verdict::Rejected("expired", "x".into()), "request", true).map(|(c, _)| c),
            Some("expired")
        );
    }

    /// Micro-benchmark of the Mode B cache-HIT hot path, to decide whether caching the derived
    /// PEM (skipping JSON-parse + JWK->PEM per request) is worth it vs just the signature verify.
    /// Run with: cargo +1.97.0 test --lib -- --ignored --nocapture bench_mode_b_hot_path
    #[test]
    #[ignore]
    fn bench_mode_b_hot_path() {
        use crate::jwk::Jwks;
        use std::time::Instant;

        // A realistic single-key JWKS body (EC P-256), as an IdP would serve it.
        let jwk = {
            use crate::jwk::Jwk;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine;
            use p256::elliptic_curve::sec1::ToSec1Point;
            use p256::pkcs8::DecodePublicKey;
            let pk = p256::PublicKey::from_public_key_pem(TRUSTED_PUB).unwrap();
            let ep = pk.to_sec1_point(false);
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
        };
        let jwks_body = serde_json::to_vec(&serde_json::json!({ "keys": [ {
            "kty": jwk.kty, "kid": jwk.kid, "alg": jwk.alg, "crv": jwk.crv,
            "x": jwk.x, "y": jwk.y, "use": "sig"
        } ] }))
        .unwrap();

        let token =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        let s = settings();
        let p = parse_header(&token, &s).ok().unwrap();
        let pem = {
            let j = Jwks::parse(&jwks_body).unwrap();
            jwk::jwk_to_pem(j.select(Some("pub-key-1")).unwrap()).unwrap()
        };

        const N: u32 = 2000;
        // (a) current cache-hit path: JSON parse + select + JWK->PEM
        let t = Instant::now();
        for _ in 0..N {
            let j = Jwks::parse(&jwks_body).unwrap();
            let _ = jwk::jwk_to_pem(j.select(Some("pub-key-1")).unwrap()).unwrap();
        }
        let convert_us = t.elapsed().as_nanos() as f64 / N as f64 / 1000.0;

        // (b) signature verify from an already-derived PEM (what remains regardless)
        let t = Instant::now();
        for _ in 0..N {
            let _ = verify_with_pem(&token, &p, &pem, "acme-publisher", &s, NOW);
        }
        let verify_us = t.elapsed().as_nanos() as f64 / N as f64 / 1000.0;

        println!("\n--- Mode B hot-path micro-bench (native, N={N}) ---");
        println!("(a) JSON-parse + JWK->PEM convert : {convert_us:8.2} us/op  <- saved by caching derived PEM");
        println!("(b) signature verify (unavoidable): {verify_us:8.2} us/op");
        println!(
            "    convert as % of (a+b)         : {:8.1} %",
            100.0 * convert_us / (convert_us + verify_us)
        );
        println!("---------------------------------------------------\n");
    }

    #[test]
    fn jwks_fixture_verifies_valid_jws() {
        // Replicate the integration path natively: parse the JWKS JSON fixture, select by kid,
        // convert JWK->PEM, and verify a freshly-signed JWS (fixtures on disk may have expired,
        // so sign in-test to keep this deterministic). Proves fixture JWKS -> working key.
        use crate::jwk::Jwks;
        let jwks_body = include_bytes!("../tests/fixtures/jwks.json");
        let token =
            sign(TRUSTED_PRIV, Some("acme-publisher"), Some("pub-key-1"), Some(NOW + 3600), None);
        let j = Jwks::parse(jwks_body).expect("parse fixture jwks");
        let key = j.select(Some("pub-key-1")).expect("select pub-key-1");
        let pem = jwk::jwk_to_pem(key).expect("convert");
        let s = settings();
        let p = parse_header(&token, &s).ok().expect("parse header");
        match verify_with_pem(&token, &p, &pem, "acme-publisher", &s, NOW) {
            KeyOutcome::Trusted(n) => assert_eq!(n, "acme-publisher"),
            KeyOutcome::Reject(c, d) => panic!("rejected [{c}]: {d}"),
            KeyOutcome::TryNext(e) => panic!("signature did not verify: {e:?}"),
        }
    }

    #[test]
    fn cache_entry_envelope_round_trips() {
        let body = b"{\"keys\":[]}";
        let enc = encode_entry(1_800_000_123, body);
        let (exp, got) = decode_entry(&enc).unwrap();
        assert_eq!(exp, 1_800_000_123);
        assert_eq!(got, body);
        assert!(decode_entry(&[0u8; 4]).is_none(), "too-short entry must be rejected");
    }

    /// rejectStatusCode must be in [400, 599]; values outside that range must fail closed.
    /// Also verifies that valid boundary and interior values are accepted.
    #[test]
    fn config_reject_status_code_range_validation() {
        // Values that must be rejected.
        for bad in [200i64, -1, 600] {
            // Config stores the field as Option<i64> (generated from integer schema).
            let mut c = cfg_one_pinned(None, None);
            c.reject_status_code = Some(bad);
            assert!(
                Settings::from(&c).is_err(),
                "rejectStatusCode {bad} should be rejected (out of 400-599 range)"
            );
        }
        // Values that must be accepted.
        for good in [400i64, 401, 403, 500, 599] {
            let mut c = cfg_one_pinned(None, None);
            c.reject_status_code = Some(good);
            let s = Settings::from(&c)
                .unwrap_or_else(|e| panic!("rejectStatusCode {good} should be accepted: {e}"));
            assert_eq!(s.reject_status, good as u32);
        }
        // Default (None) must resolve to 403 without error.
        let c = cfg_one_pinned(None, None);
        let s = Settings::from(&c).expect("default rejectStatusCode (403) must be valid");
        assert_eq!(s.reject_status, 403);
    }

    // ---- RFC 9421 minimum covered-component checks (issue #3) ----

    /// A Settings fixture that uses the RFC 9421 mechanism with one pinned EC publisher.
    fn settings_rfc9421() -> Settings {
        Settings {
            mechanism: Mechanism::Rfc9421,
            verify_request: true,
            verify_response: true,
            signature_header: "X-MCP-Server-Signature".into(),
            allowed_algorithms: vec![
                "ecdsa-p256-sha256".into(),
                "ecdsa-p384-sha384".into(),
                "rsa-pss-sha512".into(),
                "ES256".into(),
                "RS256".into(),
            ],
            required_publisher_claim: "publisher".into(),
            trusted: vec![TrustedPublisher {
                name: "acme-publisher".into(),
                kid: Some("pub-key-1".into()),
                alg: Some("ecdsa-p256-sha256".into()),
                source: KeySource::Pinned(TRUSTED_PUB.to_string()),
            }],
            enforce: true,
            reject_status: 403,
            jwks_ttl_secs: 3600,
            jwks_serve_stale: false,
            required_components: vec![],
        }
    }

    /// Request signature covering only an unrelated header (not @method, @path) → rejected.
    #[test]
    fn rfc9421_request_missing_method_and_path_is_rejected() {
        let covered = vec!["content-type".to_string()];
        let s = settings_rfc9421();
        match check_required_components(&covered, Phase::Request, &s) {
            Err(Verdict::Rejected(code, detail)) => {
                assert_eq!(code, "missing_required_component");
                assert!(
                    detail.contains("@method"),
                    "detail should name the missing component, got: {detail}"
                );
            }
            other => panic!("expected Rejected(missing_required_component), got {other:?}"),
        }
    }

    /// Request signature covering @method and @path → passes the component check.
    #[test]
    fn rfc9421_request_with_method_and_path_passes_component_check() {
        let covered = vec!["@method".to_string(), "@path".to_string()];
        let s = settings_rfc9421();
        assert!(
            check_required_components(&covered, Phase::Request, &s).is_ok(),
            "signature covering @method + @path should pass the component check"
        );
    }

    /// Response signature covering only @status → passes the component check.
    #[test]
    fn rfc9421_response_with_status_passes_component_check() {
        let covered = vec!["@status".to_string()];
        let s = settings_rfc9421();
        assert!(
            check_required_components(&covered, Phase::Response, &s).is_ok(),
            "response signature covering @status should pass the component check"
        );
    }

    // ---- Issue #7: JWKS malformed 200 response must NOT pollute the cache ----

    /// A minimal Cache backed by a HashMap. `RefCell` lets us implement the `&self`-only trait
    /// signature while still mutating the inner map; single-threaded use only (fine for tests).
    struct MockCache(std::cell::RefCell<std::collections::HashMap<String, Vec<u8>>>);

    impl MockCache {
        fn new() -> Self {
            Self(std::cell::RefCell::new(std::collections::HashMap::new()))
        }

        fn insert(&self, key: &str, value: Vec<u8>) {
            self.0.borrow_mut().insert(key.to_string(), value);
        }

        fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(key).cloned()
        }
    }

    impl pdk::cache::Cache for MockCache {
        fn save(&self, key: &str, value: Vec<u8>) -> Result<(), pdk::cache::CacheError> {
            self.0.borrow_mut().insert(key.to_string(), value);
            Ok(())
        }

        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(key).cloned()
        }

        fn delete(&self, key: &str) -> Option<Vec<u8>> {
            self.0.borrow_mut().remove(key)
        }

        fn purge(&self) {
            self.0.borrow_mut().clear();
        }
    }

    /// Build a Settings with `jwks_serve_stale` set to the given value. The other JWKS-relevant
    /// fields are set to realistic values; the rest are filler.
    fn settings_jwks(serve_stale: bool) -> Settings {
        Settings {
            mechanism: Mechanism::Jws,
            verify_request: true,
            verify_response: false,
            signature_header: "X-MCP-Server-Signature".into(),
            allowed_algorithms: vec!["ES256".into()],
            required_publisher_claim: "publisher".into(),
            trusted: vec![],
            enforce: true,
            reject_status: 403,
            jwks_ttl_secs: 3600,
            jwks_serve_stale: serve_stale,
            required_components: vec![],
        }
    }

    /// Pre-load the cache with a stale (expired) but valid JWKS body under `cache_key`.
    /// "Stale" means `exp_at < now`, so the cache-fresh check fails and a refetch is attempted.
    fn seed_stale_cache(cache: &MockCache, cache_key: &str, body: &[u8], now: i64) {
        cache.insert(cache_key, encode_entry(now - 1, body));
    }

    /// Hardening (issue #7, stale-serve ON): a cache that holds valid JWKS keys (stale) must
    /// survive a refetch that returns HTTP 200 with malformed JSON. The old body must still be
    /// accessible and the cache entry must NOT be overwritten with the garbage response.
    #[tokio::test]
    async fn jwks_malformed_200_does_not_overwrite_stale_cache_serve_stale_on() {
        use httpmock::MockServer;

        // Serve invalid JSON from a local mock HTTP server.
        let server = MockServer::start();
        let _mock = server.mock(|when, then| {
            when.method("GET").path("/jwks");
            then.status(200).header("content-type", "application/json").body("not-valid-json!!!");
        });

        let good_jwks = include_bytes!("../tests/fixtures/jwks.json");
        let cache = MockCache::new();
        let cache_key = format!("http://{}:{}/jwks", server.host(), server.port());
        let now = NOW; // fixed "now" = 1_800_000_000

        // Seed the cache with a stale but valid entry.
        seed_stale_cache(&cache, &cache_key, good_jwks, now);

        let s = settings_jwks(true /* serve_stale = true */);

        // Perform the resolution; the fetch closure calls the mock server via reqwest.
        let result = resolve_jwks_body(&cache_key, &s, &cache, now, || async {
            let url = cache_key.clone();
            async move {
                reqwest::get(&url)
                    .await
                    .map_err(|e| format!("reqwest error: {e}"))?
                    .bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|e| format!("reqwest body error: {e}"))
            }
            .await
        })
        .await;

        // With serve_stale = true, we should get the OLD (valid) body back, not an error.
        assert!(
            result.is_ok(),
            "stale-serve should return ok on malformed 200; got: {:?}",
            result.err()
        );
        let returned_body = result.unwrap();
        assert_eq!(
            returned_body, good_jwks,
            "returned body must be the ORIGINAL good JWKS, not the malformed response"
        );

        // The cache entry must still hold the original good data (not overwritten with garbage).
        let cached_raw = cache.get_raw(&cache_key).expect("cache must still have an entry");
        let (_, cached_body) = decode_entry(&cached_raw).expect("cache entry must decode");
        assert_eq!(
            cached_body, good_jwks,
            "cache must NOT have been overwritten with the malformed 200 response"
        );
    }

    /// Hardening (issue #7, stale-serve OFF): a cache that holds valid JWKS keys (stale) must
    /// survive a refetch that returns HTTP 200 with malformed JSON. With stale-serve disabled the
    /// call must fail with `jwks_parse_failed` and the cache entry must remain untouched.
    #[tokio::test]
    async fn jwks_malformed_200_fails_closed_and_does_not_overwrite_cache_serve_stale_off() {
        use httpmock::MockServer;

        let server = MockServer::start();
        let _mock = server.mock(|when, then| {
            when.method("GET").path("/jwks");
            then.status(200)
                .header("content-type", "application/json")
                // Plain garbage that serde_json cannot parse as JWKS JSON.
                .body("<<<malformed>>>");
        });

        let good_jwks = include_bytes!("../tests/fixtures/jwks.json");
        let cache = MockCache::new();
        let cache_key = format!("http://{}:{}/jwks", server.host(), server.port());
        let now = NOW;

        seed_stale_cache(&cache, &cache_key, good_jwks, now);

        let s = settings_jwks(false /* serve_stale = false */);

        let result = resolve_jwks_body(&cache_key, &s, &cache, now, || async {
            let url = cache_key.clone();
            async move {
                reqwest::get(&url)
                    .await
                    .map_err(|e| format!("reqwest error: {e}"))?
                    .bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|e| format!("reqwest body error: {e}"))
            }
            .await
        })
        .await;

        // With serve_stale = false, the call must fail.
        assert!(result.is_err(), "stale-serve off + malformed 200 must fail closed; got ok");
        let (code, _detail) = result.unwrap_err();
        assert_eq!(code, "jwks_parse_failed", "failure code must be jwks_parse_failed");

        // The cache entry must still hold the original good data.
        let cached_raw = cache.get_raw(&cache_key).expect("cache must still have an entry");
        let (_, cached_body) = decode_entry(&cached_raw).expect("cache entry must decode");
        assert_eq!(
            cached_body, good_jwks,
            "cache must NOT have been overwritten with the malformed 200 response"
        );
    }
}
