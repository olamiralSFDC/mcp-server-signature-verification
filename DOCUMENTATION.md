# MCP Server Signature Verification — Policy Documentation

Supply-chain provenance for MCP — verifies that a request or response carries a valid signature from a trusted MCP publisher and, when the signature covers `content-digest`, that the body has not been tampered with.

---

## Table of contents

1. [Overview](#overview)
2. [How it works](#how-it-works)
3. [Prerequisites](#prerequisites)
4. [Configuration](#configuration)
   - [Top-level fields](#top-level-fields)
   - [Trusted publisher fields](#trusted-publisher-fields)
   - [Mode B — JWKS tuning](#mode-b--jwks-tuning)
   - [Mode C — Vault-bound key](#mode-c--vault-bound-key)
5. [Key source modes](#key-source-modes)
6. [Signature mechanisms](#signature-mechanisms)
7. [Policy ordering and path rewrites](#policy-ordering-and-path-rewrites)
8. [Examples](#examples)
   - [Mode A — Pinned PEM, RFC 9421](#mode-a--pinned-pem-rfc-9421)
   - [Require body binding with content-digest](#require-body-binding-with-content-digest)
   - [Mode B — JWKS URL with key rotation](#mode-b--jwks-url-with-key-rotation)
   - [Mode C — Vault-bound key](#mode-c--vault-bound-key-example)
   - [Multiple trusted publishers](#multiple-trusted-publishers)
   - [JWS fallback mechanism](#jws-fallback-mechanism)
   - [Verify request instead of response](#verify-request-instead-of-response)
   - [Safe rollout with observe mode](#safe-rollout-with-observe-mode)
9. [Signing a server (publisher side)](#signing-a-server-publisher-side)
10. [Build and publish](#build-and-publish)
11. [Troubleshooting](#troubleshooting)
12. [FAQ & See Also](#faq--see-also)

---

## Overview

**MCP Server Signature Verification** provides cryptographic publisher authentication for MCP servers at the gateway layer. Depending on configuration, the gateway verifies a digital signature on the request, on the upstream response, or on both. The signature proves the sender is a known, trusted publisher; when it covers `content-digest`, it also proves the body was not modified in transit. A message that fails verification is replaced by a local error response and is never delivered to the other side.

The policy gates access at the transport level, independent of the caller's identity. It answers the question: *"Is this MCP server who it claims to be?"* rather than *"Is this caller allowed to use these tools?"* (which is the domain of MCP access control policies).

---

## How it works

```
Request path (verifyRequest = true):

  Caller ──► [ MCP Simplified ABAC ] ──► [ MCP Server Signature Verification ] ──► MCP server
                                                       ↑
                                          Verifies signature on the inbound request

Response path (verifyResponse = true, default):

  Caller ◄── [ MCP Server Signature Verification ] ◄── MCP server
                        ↑
           Verifies signature on the upstream response
```

At policy load time, the trusted publisher configuration is compiled into an in-memory allowlist. At runtime, for each verified phase the policy:

1. Reads the signature from the HTTP message (RFC 9421 `Signature` / `Signature-Input` headers, or the configured JWS header).
2. Looks up the publisher claim in the signature payload and resolves the matching trusted publisher entry.
3. Fetches or uses the cached public key (Mode A: from config; Mode B: from JWKS; Mode C: from vault).
4. Checks the algorithm is in the allowlist (anti-downgrade) and, for RFC 9421, that the signature covers the required components (`@method` + `@path` on requests, `@status` on responses, or `requiredComponents`).
5. Verifies the cryptographic signature and its validity window: RFC 9421 `created` / `expires` (`expires` is mandatory and `expires - created` may not exceed 300 seconds), or JWS `exp` / optional `nbf`.
6. If the signature covers `content-digest`, hashes the body and compares it with the signed digest.
7. On failure: returns the configured status (default `403`) when `enforcement: enforce` — on both the request and response legs — or logs and continues when `enforcement: observe`.

---

## Prerequisites

| Requirement | Details |
|---|---|
| **MCP proxy instance** | The API instance must be an MCP or HTTP proxy. |
| **Omni Gateway** | Flex gateway v1.11.0 or later. |
| **Publisher signing** | The upstream MCP server must sign its responses (or requests) using one of the supported mechanisms. See [Signing a server](#signing-a-server-publisher-side). |

No other policies are required before this one. It operates independently of JWT Validation.

---

## Configuration

### Top-level fields

| Field | Type | Default | Description |
|---|---|---|---|
| `verifyRequest` | boolean | `false` | Verify the signature on the **inbound request**. Use when the signed party is on the request side (e.g. a publisher onboarding assertion). |
| `verifyResponse` | boolean | `true` | Verify the signature on the **upstream response**. The standard case: the MCP server proves its provenance on every response. |
| `mechanism` | `rfc9421` \| `jws` \| `auto` | `rfc9421` | Signature mechanism. `rfc9421` = IETF HTTP Message Signatures (standards-conformant, default). `jws` = compact JWS in a header (fallback). `auto` = prefer RFC 9421, fall back to JWS. See [Signature mechanisms](#signature-mechanisms). |
| `signatureHeader` | string | `X-MCP-Server-Signature` | HTTP header name carrying the compact JWS (`mechanism=jws` or `auto`). |
| `allowedAlgorithms` | string[] | `["ecdsa-p256-sha256","ecdsa-p384-sha384","rsa-pss-sha512","ES256","RS256"]` | Accepted algorithm identifiers. The presented algorithm must be in this list (anti-downgrade protection). For RFC 9421 use the HTTP Signature Algorithm names; for JWS use the `alg` header values. |
| `requiredPublisherClaim` | string | `"publisher"` | JWS payload claim (or RFC 9421 `keyid` parameter) that names the publisher, matched against `trustedPublishers[].name`. |
| `trustedPublishers` | array | `[]` | Allowlist of trusted publishers. Each entry configures one publisher's key source. See [Trusted publisher fields](#trusted-publisher-fields). |
| `jwksCacheTtlSeconds` | integer | `3600` | JWKS cache TTL in seconds (Mode B only). How long a fetched JWKS document is reused before a refetch. |
| `jwksServeStaleOnError` | boolean | `false` | If `true`, serve stale cached keys when a JWKS refetch fails instead of failing. See [Mode B — JWKS tuning](#mode-b--jwks-tuning). |
| `vaultPublisherName` | string | — | Publisher name for the vault-bound key (Mode C). Required when `vaultPublisherKeyPem` is set. Matched against the signature's publisher claim. |
| `vaultPublisherKid` | string | — | Optional `kid` for the vault-bound key (Mode C). Used to match the signature's `kid`. |
| `vaultPublisherAlg` | string | — | Optional algorithm constraint for the vault-bound key (Mode C). |
| `vaultPublisherKeyPem` | string | — | SPKI PEM public key for one publisher, resolved from Anypoint Secrets Manager or an external vault at init (Mode C). Mark as "Use a stored secret" in the API Manager UI. See [Mode C — Vault-bound key](#mode-c--vault-bound-key). |
| `requiredComponents` | string[] | unset | RFC 9421 only. Components every accepted signature **must** cover (case-sensitive, as written in `Signature-Input`, e.g. `@method`, `@path`, `content-digest`). Extra covered components are allowed. When unset the built-in minimum applies per phase: `@method` + `@path` on requests, `@status` on responses. When set, the list replaces the built-in minimum for **both** phases. |
| `enforcement` | `enforce` \| `observe` | `enforce` | `enforce` = reject on signature failure (fail-closed). `observe` = log the violation but allow the request through (for staged rollout). |
| `rejectStatusCode` | integer | `403` | HTTP status returned when enforcement rejects a request. |

> **At least one of `verifyRequest` / `verifyResponse` must be `true`**, and at least one trusted publisher must be configured (via `trustedPublishers` or `vaultPublisherKeyPem`). The policy fails to load otherwise.

### Trusted publisher fields

Each entry in `trustedPublishers` configures one trusted publisher. Supply exactly one of `publicKeyPem` (Mode A) or `jwksUrl` (Mode B):

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Publisher identifier. Matched against the `requiredPublisherClaim` in the signature payload. Must be unique across the publisher list. |
| `kid` | string | No | Key ID. For Mode A, restricts which key this entry matches when the signature carries a `kid`. For Mode B, used to select the specific key from the JWKS document by `kid`. |
| `alg` | string | No | Expected algorithm. When set, the signature's `alg` must match this value in addition to being in `allowedAlgorithms`. Provides per-publisher algorithm pinning. |
| `publicKeyPem` | string | Mode A | SPKI PEM-encoded public key for this publisher. Mutually exclusive with `jwksUrl`. Embedded in config; rotation requires a policy redeployment. |
| `jwksUrl` | string | Mode B | URL of a JWKS endpoint. Keys are fetched at first use, cached for `jwksCacheTtlSeconds`, and selected by `kid`. Mutually exclusive with `publicKeyPem`. |

### Mode B — JWKS tuning

| Field | Default | Description |
|---|---|---|
| `jwksCacheTtlSeconds` | `3600` | How long (seconds) to cache a fetched JWKS document before refetching. Set lower to pick up key rotations faster; set higher to reduce network traffic and tolerate JWKS endpoint outages. |
| `jwksServeStaleOnError` | `false` | When a refetch fails (network error or non-200 response) and an expired copy is cached: `false` = fail-closed (the enforce/observe switch applies); `true` = serve the stale keys and log a warning (availability over strict freshness). |

### Mode C — Vault-bound key

Mode C uses a top-level `security:sensitive` field (`vaultPublisherKeyPem`) that API Manager (connected mode) can bind to a secret in Anypoint Secrets Manager or a connected external vault. The resolved PEM is injected at policy init time.

| Field | Description |
|---|---|
| `vaultPublisherName` | Publisher name matched against the signature's publisher claim. Required when `vaultPublisherKeyPem` is set. |
| `vaultPublisherKid` | Optional `kid` for the vault-bound key. |
| `vaultPublisherAlg` | Optional algorithm constraint for the vault-bound key. |
| `vaultPublisherKeyPem` | The public key PEM, resolved from the vault at init. Mark as "Use a stored secret" in API Manager UI. |

> **Note:** A public verification key is not itself secret — the private signing key lives with the publisher and never enters the gateway. Vaulting the public key is a governance and rotation convenience, not a secrecy requirement.

---

## Key source modes

| Mode | Field | Key delivery | Key rotation |
|---|---|---|---|
| **A — Pinned PEM** | `publicKeyPem` | Embedded in the policy config | Requires policy redeployment |
| **B — JWKS URL** | `jwksUrl` | Fetched from a URL, cached by TTL | Automatic — publish new key to JWKS, old cache expires |
| **C — Vault secret** | `vaultPublisherKeyPem` | Injected at init from Anypoint Secrets Manager / external vault | Rotate the secret in the vault; gateway picks it up at next init |

Publishers in the same `trustedPublishers` array may mix modes freely.

---

## Signature mechanisms

### RFC 9421 — HTTP Message Signatures (default)

[IETF RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) signs specific HTTP message components (method, path, headers, body digest) in-place. The gateway reads the `Signature-Input` header to determine what was signed and the `Signature` header for the cryptographic value.

**Supported algorithms:** `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`, and others in the `allowedAlgorithms` list.

This is the recommended mechanism — it is standards-conformant, covers HTTP components in the message rather than a separate payload, and, with `content-digest` covered, binds the body. Signatures are short-lived (`expires` is mandatory, at most 300 seconds after `created`), which bounds replay.

> **Response signature component restriction:** Response signatures cannot reference request-derived components (`@method`, `@path`, `@authority`, `@scheme`) in this policy version. These fields are unavailable on the response phase and their RFC 9421 §4.2 request-binding parameter (`;req`) is not yet supported. Response signatures should cover `@status` and `content-digest`.

> **Response phase is fail-closed.** With `enforcement: enforce`, every verification failure on the response leg — absent signature, malformed or invalid signature, untrusted key, expired signature, missing required component, missing `Content-Digest` header, or a body that does not match the signed `Content-Digest` — replaces the upstream response with a local `rejectStatusCode` (default 403) JSON reply. The unverified upstream body is never delivered to the client, and no 2xx status is returned for a rejected response. Header-only checks run before the body is read; when `content-digest` is covered the gateway holds the response headers while the body is buffered and hashed, so the status can still be changed on a mismatch. This behaviour was validated on Flex Gateway 1.13.0. With `enforcement: observe` the violation is only logged and the response is forwarded unchanged.

### JWS — Compact JSON Web Signature (fallback)

A compact JWS (`header.payload.signature`) presented in the `signatureHeader` HTTP header. Useful for publishers that cannot emit RFC 9421 signatures, or for a pre-minted durable signed credential (e.g. an onboarding attestation).

The JWS payload must contain:
- The `requiredPublisherClaim` (default: `publisher`) identifying the publisher.
- `exp` (expiry) and optionally `nbf` (not-before) for temporal validation.

**Supported algorithms:** `ES256`, `RS256`, and others in the `allowedAlgorithms` list.

### Auto

Prefer RFC 9421 when `Signature-Input` / `Signature` headers are present; fall back to the JWS header otherwise. Useful during a migration period when publishers are transitioning between mechanisms.

---

## Policy ordering and path rewrites

`@path` and `@authority` in RFC 9421 signatures are taken from the request **as the gateway sees it**. If another policy or the API's base path configuration rewrites the path or `Host` header **before** this policy runs, the publisher's signature (computed over the original values) will not verify.

**Ordering requirement:** apply this policy **before** any policy that rewrites the request path or `Host` header.

> **Base path note:** if the API instance has a base path (e.g. `/api/v1`), `@path` in the gateway context includes that base path. Publishers must sign the full path as seen by the gateway — for example `/api/v1/mcp/tools/list`, not `/mcp/tools/list`.

### RFC 9421 component sensitivity to rewrites

| Component | Value source | Affected by rewrites? |
|---|---|---|
| `@method` | HTTP method | No |
| `@path` | Full request path at gateway | Yes — apply before path rewrites |
| `@authority` | `Host` header | Yes — apply before host rewrites |
| `@status` | Response status | No |

---

## Examples

### Mode A — Pinned PEM, RFC 9421

Verify the upstream MCP server's response using a pinned EC public key. This is the simplest configuration — no external dependencies at runtime:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyRequest: false
    verifyResponse: true
    mechanism: rfc9421
    allowedAlgorithms:
      - ecdsa-p256-sha256
    enforcement: enforce
    rejectStatusCode: 403
    trustedPublishers:
      - name: acme-mcp-server
        kid: pub-key-1
        alg: ecdsa-p256-sha256
        publicKeyPem: |
          -----BEGIN PUBLIC KEY-----
          MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
          -----END PUBLIC KEY-----
```

**When to use:** Development, test environments, or production when the publisher does not rotate keys frequently and the operational overhead of redeploying the policy on key rotation is acceptable.

### Require body binding with `content-digest`

Require every response signature to cover `content-digest`, so a tampered body is rejected even if the headers are intact:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: rfc9421
    requiredComponents:
      - "@status"
      - content-digest
    enforcement: enforce
    trustedPublishers:
      - name: acme-mcp-server
        kid: pub-key-1
        publicKeyPem: |
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
```

The upstream must send a `Content-Digest` header ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530), e.g. `sha-256=:<base64>:`) and cover it in `Signature-Input`. A missing header, a missing component, or a body that does not hash to the signed digest returns `rejectStatusCode`. `requiredComponents` replaces the built-in minimum for **both** phases, so if you also enable `verifyRequest`, include the request components you need (e.g. `@method`, `@path`).

### Mode B — JWKS URL with key rotation

Trust a publisher whose keys are published at a JWKS endpoint. Keys are cached for 1 hour and refreshed automatically:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: rfc9421
    enforcement: enforce
    trustedPublishers:
      - name: acme-mcp-server
        jwksUrl: https://keys.acme.example/.well-known/jwks.json
    jwksCacheTtlSeconds: 3600
    jwksServeStaleOnError: false
```

**When to use:** Production environments where the publisher needs to rotate keys without a gateway redeployment. JWKS-based rotation is automatic: the publisher adds a new key and removes the old one; the policy picks it up when the cache TTL expires.

### Mode C — Vault-bound key {#mode-c--vault-bound-key-example}

Bind the public key to a secret in Anypoint Secrets Manager. In API Manager, set `vaultPublisherKeyPem` to "Use a stored secret":

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: rfc9421
    enforcement: enforce
    vaultPublisherName: acme-mcp-server
    vaultPublisherKid: pub-key-1
    vaultPublisherAlg: ecdsa-p256-sha256
    vaultPublisherKeyPem: "<resolved from vault at init>"
```

**When to use:** Connected mode deployments where keys are managed in Anypoint Secrets Manager or an external vault (HashiCorp Vault, AWS Secrets Manager). The key is never stored in the policy config file — the gateway resolves it at startup.

### Multiple trusted publishers

Trust multiple publishers in the same policy instance. Each can use a different key source and algorithm:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: auto
    enforcement: enforce
    trustedPublishers:
      - name: internal-mcp-server
        kid: pub-key-1
        alg: ecdsa-p256-sha256
        publicKeyPem: |
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
      - name: partner-mcp-server
        jwksUrl: https://keys.partner.example/.well-known/jwks.json
```

### JWS fallback mechanism

For a publisher that cannot emit RFC 9421 signatures, use a compact JWS in a custom header:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: jws
    signatureHeader: X-MCP-Server-Signature
    allowedAlgorithms:
      - ES256
    requiredPublisherClaim: publisher
    enforcement: enforce
    trustedPublishers:
      - name: acme-mcp-server
        kid: pub-key-1
        publicKeyPem: |
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
```

The JWS payload must include `{ "publisher": "acme-mcp-server", "exp": <unix timestamp> }`.

### Verify request instead of response

Verify a signed assertion on the inbound request (e.g. an onboarding call where the caller presents a publisher credential):

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyRequest: true
    verifyResponse: false
    mechanism: jws
    signatureHeader: X-Publisher-Assertion
    enforcement: enforce
    trustedPublishers:
      - name: acme-mcp-server
        publicKeyPem: |
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
```

### Safe rollout with observe mode

Validate the configuration against real traffic before enforcing. All calls pass through; violations are logged:

```yaml
- policyRef:
    name: mcp-server-signature-verification-flex
  config:
    verifyResponse: true
    mechanism: rfc9421
    enforcement: observe
    trustedPublishers:
      - name: acme-mcp-server
        jwksUrl: https://keys.acme.example/.well-known/jwks.json
```

Switch to `enforcement: enforce` once the gateway logs confirm expected behavior.

---

## Signing a server (publisher side)

The gateway verifies; the MCP server signs. The signing implementation is outside the scope of this policy, but the requirements are:

**For RFC 9421:**
- Sign at least the required components: `@method` and `@path` for requests, `@status` for responses (response signatures cannot cover `@method`, `@path`, `@authority` or `@scheme`). Add `content-digest` to bind the body.
- Include `created` and `expires` in `Signature-Input`; `expires` is mandatory and `expires - created` must not exceed 300 seconds.
- Include a `keyid` parameter in `Signature-Input` matching the `kid` configured in `trustedPublishers`.
- Use an algorithm in the `allowedAlgorithms` list.

**For JWS:**
- Mint a compact JWS with:
  - `alg` matching the `allowedAlgorithms` list.
  - `kid` matching the publisher's configured `kid` (if set).
  - Payload containing the `requiredPublisherClaim` (default: `publisher`) set to the publisher's configured `name`.
  - `exp` (Unix timestamp) for temporal validity.
- Present the JWS in the `signatureHeader` HTTP header.

The `gen-test-keys.sh` script in the repository generates EC and RSA key pairs suitable for testing.

---

## Build and publish

### Requirements

- Rust toolchain 1.97.0 (`rust-toolchain.toml` pins this automatically)
- `wasm32-wasip1` target: `rustup target add --toolchain 1.97.0 wasm32-wasip1`
- A real Anypoint organization id in `[package.metadata.anypoint] group_id` in `Cargo.toml` for local builds (the committed value is the placeholder `<YOUR_ANYPOINT_ORG_ID>`, which the CLI rejects)
- `cargo-anypoint` and `anypoint-cli-v4`: `make setup`

### Commands

```bash
# Build (compiles to WASM, generates definition + implementation GCL)
make build

# Run unit tests (no gateway required)
cargo +1.97.0 test --lib

# Generate throwaway test keypairs (required once on a clean checkout, before `make test`)
./gen-test-keys.sh

# Run the integration tests against a real Flex Gateway in Docker (needs the keys above)
make test

# Regenerate JWS / JWKS test fixtures after key or publisher name changes
cargo +1.97.0 run --example mint_fixtures

# Publish a release version to Exchange
make release
```

`make release` publishes two Exchange assets:

- **`mcp-server-signature-verification`** — the definition (config form schema)
- **`mcp-server-signature-verification-flex`** — the implementation (WASM binary)

Apply the **definition** asset in API Manager, not the `-flex` implementation asset.

### Applying in API Manager

1. Add **MCP Server Signature Verification** at the desired position in the policy chain.
2. Configure `trustedPublishers` with at least one entry (or use the vault fields for Mode C).
3. Set `verifyRequest`, `verifyResponse`, and `mechanism` to match the publisher's signing setup.
4. Start with `enforcement: observe`, validate the logs, then switch to `enforce`.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| All responses rejected (403) | No trusted publisher matches the signature's publisher claim. | Check that the `name` in `trustedPublishers` matches the `publisher` claim in the signature payload exactly. |
| `InternalFailure` on JWKS fetch (Mode B) | The JWKS endpoint is unreachable when the policy loads. | Ensure the gateway container can reach the JWKS URL. For local mode, attach the network at container start (`docker run --network`), not afterward. |
| `invalid algorithm` rejection | The signature's algorithm is not in `allowedAlgorithms`. | Add the algorithm to `allowedAlgorithms`, or reconfigure the publisher to sign with an accepted algorithm. |
| `token expired` / signature expired rejection | The JWS `exp` (or RFC 9421 `expires`) is in the past. | The publisher must mint short-lived signatures and refresh them. Check clock synchronization between the publisher and gateway. |
| Valid-looking RFC 9421 signature rejected | The signature omits `expires`, has `expires - created` above 300 s, or does not cover the required components. | Add `expires`, keep the lifetime at or below 300 s, and cover `@method` + `@path` (request) or `@status` (response), or whatever `requiredComponents` lists. |
| Response with `content-digest` rejected | The body does not hash to the signed digest, or the `Content-Digest` header is missing. | Compute the digest over the exact bytes sent and make sure no intermediary re-encodes the body. |
| `kid not found` rejection | The signature's `kid` does not match any key in the JWKS or the configured entry. | Verify the `kid` in `trustedPublishers[].kid` matches what the publisher puts in the signature. For JWKS, confirm the JWKS document contains a key with that `kid`. |
| Policy refuses to load | No trusted publisher configured, or both `verifyRequest` and `verifyResponse` are `false`. | Ensure at least one publisher is in `trustedPublishers` (or `vaultPublisherKeyPem` is set), and at least one phase is enabled. |
| Config change does not take effect immediately | The gateway polls for config updates. | Wait ~15–30 seconds after saving and retry. |

---

## FAQ & See Also

### What is NOT covered by signature verification?

**Body content is not bound unless `content-digest` is included in the covered components.** RFC 9421 signatures cover only the HTTP message components explicitly listed in `Signature-Input`. If the publisher does not include `content-digest` (see [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)) in the signed components, the response body can be modified in transit without invalidating the signature.

**Expiry is mandatory.** RFC 9421 signatures must carry `created` and `expires`, and `expires - created` may not exceed 300 seconds; JWS tokens must carry `exp` (`nbf` is optional). A signature without them is rejected. Publishers must mint short-lived signatures and refresh them.

**Replay inside the validity window is not detected.** If a valid signature is captured and replayed before it expires, the policy cannot distinguish the replay from the original. To reduce the window, use short-lived signatures (e.g. 60–300 seconds) and pair with a nonce or request-unique header included in the signed components.

**The policy does not inspect message content.** It proves who signed the message, not that the call is allowed; it does not parse MCP messages or authorize tool calls.

### JWS vs RFC 9421 — when to choose each?

| Criterion | RFC 9421 (default) | JWS (fallback) |
|---|---|---|
| Standards conformance | IETF standard; auditable, interoperable | JOSE/JWT ecosystem; widely understood |
| What is signed | HTTP message components (method, path, headers, body digest) | A free-form JSON payload in a header |
| Body binding | Supported via `content-digest` ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)) | Not natively — body is not part of the JWS |
| Publisher complexity | Requires an HTTP Message Signatures library | Any JWT library |
| Best for | New integrations, standards-compliant publishers | Legacy publishers, pre-minted attestation tokens |

**Choose RFC 9421** when: the publisher controls its HTTP stack and can integrate an RFC 9421 signing library; you need body-binding; you require standards-conformant audit trails.

**Choose JWS** when: the publisher cannot emit RFC 9421 signatures (e.g. a third-party server you do not control); you are using a pre-minted, durable signed credential (an onboarding assertion rather than a per-request signature); you need maximum library availability across languages.

**Use `auto`** during a migration period when some publishers have already upgraded to RFC 9421 and others have not.

### What components must be covered?

For **request phase** (`verifyRequest: true`), the signature must cover at minimum:
- `@method` — the HTTP method
- `@path` — the request path

For **response phase** (`verifyResponse: true`), the signature must cover at minimum:
- `@status` — the HTTP response status code

Additional recommended components for stronger guarantees:
- `content-digest` — binds the body ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530))
- `@authority` — the target host
- `@target-uri` — the full request URI

The policy **enforces** this minimum: a signature that omits a required component is rejected even if the signature itself is cryptographically valid. Use `requiredComponents` to replace the built-in minimum with your own list (for example to also require `content-digest` or `@authority`). Extra covered components are always allowed. Signatures must also carry an `expires` parameter, and `expires - created` may not exceed 300 seconds.

### How does key rotation work per mode?

| Mode | Rotation trigger | Gateway downtime required? |
|---|---|---|
| **A — Pinned PEM** | Update `publicKeyPem` in the policy config and redeploy | Brief (gateway restart) |
| **B — JWKS URL** | Publish new key to the JWKS endpoint | No — cache expires after `jwksCacheTtlSeconds` |
| **C — Vault secret** | Rotate the secret in Anypoint Secrets Manager / external vault | No — resolved at next gateway init |

For zero-downtime rotation with Mode B, publish the new key to the JWKS *before* revoking the old key, and wait at least one full `jwksCacheTtlSeconds` interval before removing the old key from the JWKS.

### What is the recommended policy ordering?

Signature verification is about publisher identity, not caller authorization, so it is independent of JWT Validation and MCP Simplified ABAC. The one hard rule is to apply it **before** any policy that rewrites the request path or `Host` header (see [Policy ordering and path rewrites](#policy-ordering-and-path-rewrites)). A typical chain:

```
Caller -> JWT Validation -> MCP Simplified ABAC -> MCP Server Signature Verification -> MCP server
```

If the policy is bound as an **outbound** policy, it runs on the response path after the upstream server has responded, which is the standard `verifyResponse: true` use case.

### See also

- [IETF RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [IETF RFC 9530 — Digest Fields](https://www.rfc-editor.org/rfc/rfc9530) (body binding via `content-digest`)
- [Anypoint PDK Documentation](https://docs.mulesoft.com/pdk/latest/)
- [Anypoint Secrets Manager](https://docs.mulesoft.com/anypoint-security/secrets-manager)
- [MCP Simplified ABAC policy](https://anypoint.mulesoft.com/exchange/) (companion policy for tool-level access control)
