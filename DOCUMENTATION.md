# MCP Server Signature Verification — Policy Documentation

Supply-chain provenance for MCP — verifies that an upstream MCP server is an authentic, trusted publisher and has not been tampered with, before the gateway routes any traffic to it.

---

## Table of contents

1. [Overview](#overview)
2. [How it works](#how-it-works)
3. [Prerequisites](#prerequisites)
4. [Configuration reference](#configuration-reference)
   - [Top-level fields](#top-level-fields)
   - [Trusted publisher fields](#trusted-publisher-fields)
   - [Mode B — JWKS tuning](#mode-b--jwks-tuning)
   - [Mode C — Vault-bound key](#mode-c--vault-bound-key)
5. [Key source modes](#key-source-modes)
6. [Signature mechanisms](#signature-mechanisms)
7. [Policy ordering and path rewrites](#policy-ordering-and-path-rewrites)
8. [Examples](#examples)
   - [Mode A — Pinned PEM, RFC 9421](#mode-a--pinned-pem-rfc-9421)
   - [Mode B — JWKS URL with key rotation](#mode-b--jwks-url-with-key-rotation)
   - [Mode C — Vault-bound key](#mode-c--vault-bound-key-example)
   - [Multiple trusted publishers](#multiple-trusted-publishers)
   - [JWS fallback mechanism](#jws-fallback-mechanism)
   - [Verify request instead of response](#verify-request-instead-of-response)
   - [Safe rollout with observe mode](#safe-rollout-with-observe-mode)
9. [Signing a server (publisher side)](#signing-a-server-publisher-side)
10. [Build and publish](#build-and-publish)
11. [Troubleshooting](#troubleshooting)

---

## Overview

**MCP Server Signature Verification** provides cryptographic publisher authentication for MCP servers at the gateway layer. Before the gateway forwards a request to — or accepts a response from — an upstream MCP server, it verifies a digital signature proving the server belongs to a known, trusted publisher and that the signed content has not been modified in transit.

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
4. Verifies the cryptographic signature, checks the algorithm is in the allowlist (anti-downgrade), and validates temporal claims (`exp`, `nbf`).
5. On failure: returns HTTP `403` (enforce) or logs and continues (observe).

---

## Prerequisites

| Requirement | Details |
|---|---|
| **MCP proxy instance** | The API instance must be an MCP or HTTP proxy. |
| **Omni Gateway** | Flex gateway v1.11.0 or later. |
| **Publisher signing** | The upstream MCP server must sign its responses (or requests) using one of the supported mechanisms. See [Signing a server](#signing-a-server-publisher-side). |

No other policies are required before this one. It operates independently of JWT Validation.

---

## Configuration reference

### Top-level fields

| Field | Type | Default | Description |
|---|---|---|---|
| `verifyRequest` | boolean | `false` | Verify the signature on the **inbound request**. Use when the signed party is on the request side (e.g. a publisher onboarding assertion). |
| `verifyResponse` | boolean | `true` | Verify the signature on the **upstream response**. The standard case: the MCP server proves its provenance on every response. |
| `mechanism` | `rfc9421` \| `jws` \| `auto` | `rfc9421` | Signature mechanism. See [Signature mechanisms](#signature-mechanisms). |
| `signatureHeader` | string | `X-MCP-Server-Signature` | HTTP header name carrying the compact JWS (`mechanism=jws` or `auto`). |
| `allowedAlgorithms` | string[] | `["ecdsa-p256-sha256","ecdsa-p384-sha384","rsa-pss-sha512","ES256","RS256"]` | Accepted algorithm identifiers. The presented algorithm must be in this list (anti-downgrade protection). |
| `requiredPublisherClaim` | string | `publisher` | JWS payload claim that names the publisher, matched against `trustedPublishers[].name`. |
| `trustedPublishers` | array | `[]` | Allowlist of trusted publishers. See [Trusted publisher fields](#trusted-publisher-fields). |
| `jwksCacheTtlSeconds` | integer | `3600` | JWKS cache TTL in seconds (Mode B only). |
| `jwksServeStaleOnError` | boolean | `false` | If `true`, serve stale cached keys when a JWKS refetch fails. See [Mode B](#mode-b--jwks-tuning). |
| `vaultPublisherName` | string | — | Publisher name for the vault-bound key (Mode C). Required if `vaultPublisherKeyPem` is set. |
| `vaultPublisherKid` | string | — | Optional `kid` for the vault-bound key (Mode C). |
| `vaultPublisherAlg` | string | — | Optional algorithm for the vault-bound key (Mode C). |
| `vaultPublisherKeyPem` | string | — | SPKI PEM public key as a top-level sensitive field for vault binding (Mode C). See [Mode C](#mode-c--vault-bound-key). |
| `enforcement` | `enforce` \| `observe` | `enforce` | `enforce` = reject on failure (fail-closed). `observe` = log the violation but allow. |
| `rejectStatusCode` | integer | `403` | HTTP status returned on a rejected, enforced verification. |

> **At least one of `verifyRequest` / `verifyResponse` must be `true`**, and at least one trusted publisher must be configured (via `trustedPublishers` or `vaultPublisherKeyPem`). The policy fails to load otherwise.

### Trusted publisher fields

Each entry in `trustedPublishers` configures one trusted publisher. Supply exactly one of `publicKeyPem` (Mode A) or `jwksUrl` (Mode B):

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Publisher identifier. Matched against the `requiredPublisherClaim` in the signature payload. |
| `kid` | string | No | Key ID. For Mode A, restricts which key this entry matches when the signature carries a `kid`. For Mode B, used to select the key from the JWKS document. |
| `alg` | string | No | Expected algorithm. When set, the signature's algorithm must match. |
| `publicKeyPem` | string | Mode A | SPKI PEM-encoded public key. Mutually exclusive with `jwksUrl`. |
| `jwksUrl` | string | Mode B | URL of a JWKS endpoint. Keys are fetched, cached for `jwksCacheTtlSeconds`, and selected by `kid`. Mutually exclusive with `publicKeyPem`. |

### Mode B — JWKS tuning

| Field | Default | Description |
|---|---|---|
| `jwksCacheTtlSeconds` | `3600` | How long (seconds) to cache a fetched JWKS document before refetching. |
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

This is the recommended mechanism — it is standards-conformant, covers HTTP components in the message rather than a separate payload, and provides strong protection against replay and tampering.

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

Verify the upstream MCP server's response using a pinned EC public key:

```json
{
  "verifyRequest": false,
  "verifyResponse": true,
  "mechanism": "rfc9421",
  "allowedAlgorithms": ["ecdsa-p256-sha256"],
  "enforcement": "enforce",
  "rejectStatusCode": 403,
  "trustedPublishers": [
    {
      "name": "acme-mcp-server",
      "kid": "pub-key-1",
      "alg": "ecdsa-p256-sha256",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0C...\n-----END PUBLIC KEY-----"
    }
  ]
}
```

### Mode B — JWKS URL with key rotation

Trust a publisher whose keys are published at a JWKS endpoint. Keys are cached for 1 hour and refreshed automatically:

```json
{
  "verifyResponse": true,
  "mechanism": "rfc9421",
  "enforcement": "enforce",
  "trustedPublishers": [
    {
      "name": "acme-mcp-server",
      "jwksUrl": "https://keys.acme.example/.well-known/jwks.json"
    }
  ],
  "jwksCacheTtlSeconds": 3600,
  "jwksServeStaleOnError": false
}
```

### Mode C — Vault-bound key

Bind the public key to a secret in Anypoint Secrets Manager. In API Manager, set `vaultPublisherKeyPem` to "Use a stored secret":

```json
{
  "verifyResponse": true,
  "mechanism": "rfc9421",
  "enforcement": "enforce",
  "vaultPublisherName": "acme-mcp-server",
  "vaultPublisherKid": "pub-key-1",
  "vaultPublisherAlg": "ecdsa-p256-sha256",
  "vaultPublisherKeyPem": "<resolved from vault at init>"
}
```

### Multiple trusted publishers

Trust multiple publishers in the same policy instance. Each can use a different key source and algorithm:

```json
{
  "verifyResponse": true,
  "mechanism": "auto",
  "enforcement": "enforce",
  "trustedPublishers": [
    {
      "name": "internal-mcp-server",
      "kid": "pub-key-1",
      "alg": "ecdsa-p256-sha256",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
    },
    {
      "name": "partner-mcp-server",
      "jwksUrl": "https://keys.partner.example/.well-known/jwks.json"
    }
  ]
}
```

### JWS fallback mechanism

For a publisher that cannot emit RFC 9421 signatures, use a compact JWS in a custom header:

```json
{
  "verifyResponse": true,
  "mechanism": "jws",
  "signatureHeader": "X-MCP-Server-Signature",
  "allowedAlgorithms": ["ES256"],
  "requiredPublisherClaim": "publisher",
  "enforcement": "enforce",
  "trustedPublishers": [
    {
      "name": "acme-mcp-server",
      "kid": "pub-key-1",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
    }
  ]
}
```

The JWS payload must include `{ "publisher": "acme-mcp-server", "exp": <unix timestamp> }`.

### Verify request instead of response

Verify a signed assertion on the inbound request (e.g. an onboarding call where the caller presents a publisher credential):

```json
{
  "verifyRequest": true,
  "verifyResponse": false,
  "mechanism": "jws",
  "signatureHeader": "X-Publisher-Assertion",
  "enforcement": "enforce",
  "trustedPublishers": [
    {
      "name": "acme-mcp-server",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
    }
  ]
}
```

### Safe rollout with observe mode

Validate the configuration against real traffic before enforcing. All calls pass through; violations are logged:

```json
{
  "verifyResponse": true,
  "mechanism": "rfc9421",
  "enforcement": "observe",
  "trustedPublishers": [
    {
      "name": "acme-mcp-server",
      "jwksUrl": "https://keys.acme.example/.well-known/jwks.json"
    }
  ]
}
```

Switch to `"enforcement": "enforce"` once the gateway logs confirm expected behavior.

---

## Signing a server (publisher side)

The gateway verifies; the MCP server signs. The signing implementation is outside the scope of this policy, but the requirements are:

**For RFC 9421:**
- Sign the agreed HTTP components (at minimum `@method`, `@path`, and a content digest for responses with a body).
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
- `cargo-anypoint` and `anypoint-cli-v4`: `make setup`

### Commands

```bash
# Build (compiles to WASM, generates definition + implementation GCL)
make build

# Run unit tests (no gateway required)
cargo +1.97.0 test --lib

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
| `token expired` rejection | The JWS `exp` claim is in the past. | The publisher must mint short-lived JWS tokens and refresh them. Check clock synchronization between the publisher and gateway. |
| `kid not found` rejection | The signature's `kid` does not match any key in the JWKS or the configured entry. | Verify the `kid` in `trustedPublishers[].kid` matches what the publisher puts in the signature. For JWKS, confirm the JWKS document contains a key with that `kid`. |
| Policy refuses to load | No trusted publisher configured, or both `verifyRequest` and `verifyResponse` are `false`. | Ensure at least one publisher is in `trustedPublishers` (or `vaultPublisherKeyPem` is set), and at least one phase is enabled. |
| Config change does not take effect immediately | The gateway polls for config updates. | Wait ~15–30 seconds after saving and retry. |
