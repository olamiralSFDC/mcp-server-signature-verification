# MCP Server Signature Verification — custom Omni Gateway policy 

A **production-structured** MuleSoft Omni Gateway custom policy (Rust → WASM, built with the PDK) that
verifies a **JWS signature** proving an MCP server (or external party) is an **authentic, trusted publisher**
and has not been tampered with — the gateway-side piece of MCP **supply-chain provenance** .

> **Status: PROVEN.** Compiles to WASM; **53 unit tests** (crypto/logic) + **24 integration tests**
> against a **real Flex Gateway in Docker** all pass. This moves #34 from "achievable via custom policy" to
> **"proven via custom policy."** (Validated in our PoC lab, 2026-11-24.)

---

## What it does
A caller/upstream presents a compact **JWS** (in a configurable header, default `X-MCP-Server-Signature`)
whose payload names a **publisher**. The policy:
1. parses the JWS header → reads `alg`/`kid`;
2. enforces an **algorithm allowlist** (anti-downgrade);
3. selects the matching **trusted publisher** (by `kid`, else by alg);
4. **verifies the signature** against that publisher's pinned public key (via MuleSoft's own `pdk-jwt-lib`);
5. checks **temporal** validity (`exp`/`nbf`);
6. confirms the payload **`publisher` claim** matches the key owner.

Anything unsigned / malformed / wrong-alg / untrusted-key / expired / publisher-mismatch is **rejected**
(fail-closed, HTTP 403 + JSON reason) when `enforcement: enforce`; in `observe` mode the violation is logged
but allowed (for rollout/soak).

On the **response** leg the policy is fail-closed too: an absent/invalid/untrusted/expired signature, a missing
required component, or a body that does not match the signed `Content-Digest` is replaced by a local
`rejectStatusCode` reply, so an unverified upstream body is never delivered as a 2xx.

**Phase is configurable** — `verifyRequest` and/or `verifyResponse` (≥1 required). The same policy therefore
works bound **inbound** (verify what the request carries) or **outbound** (verify the upstream MCP server's
response — the core #34 case). Verified: `on_request` + `on_response` chain in one policy.

## Mode A (this build) and the roadmap
- **Mode A — pinned keys (DONE):** trusted publishers + PEM public keys from policy config. Offline, no egress.
- **Mode B — JWKS URL (designed-for):** fetch keys via the PDK HTTP client, cache via `pdk-cache-lib`. The
  config shape + `verify_token()` are structured so this layers in without changing the filter wiring.
- **Mode C — platform secret/vault (designed-for):** `pdk-jwt-lib`'s `PublicKeyProvider::Expression` is the
  hook to pull a key from Anypoint Secrets Manager / a vault. Needs a short follow-up spike to confirm the
  secret-reference binding for a custom policy.

## Config schema (`definition/gcl.yaml`)
| Property | Type | Default | Purpose |
|---|---|---|---|
| `verifyRequest` | bool | false | enforce on the request phase |
| `verifyResponse` | bool | true | enforce on the response phase |
| `signatureHeader` | string | `X-MCP-Server-Signature` | header carrying the JWS |
| `allowedAlgorithms` | string[] | `[ES256, RS256]` | accepted JWS `alg` values |
| `requiredPublisherClaim` | string | `publisher` | payload claim naming the publisher |
| `trustedPublishers` | object[] | — (**required**) | `{name, kid?, alg?, publicKeyPem}` allowlist |
| `requiredComponents` | string[] | unset | RFC 9421: components every signature must cover; unset = `@method`+`@path` (request), `@status` (response) |
| `enforcement` | enum | `enforce` | `enforce` (reject) or `observe` (log only) |
| `rejectStatusCode` | int | 403 | status on rejection |

## Build / test
```bash
# one-time toolchain (see "Toolchain gotchas" below)
rustup toolchain install 1.97.0 && rustup target add --toolchain 1.97.0 wasm32-wasip1
cargo install --locked cargo-generate@0.22.0
anypoint-cli-v4 plugins:install anypoint-pdk-plugin        # needs the cafile fix below
make setup                                                 # installs cargo-anypoint + llvm-cov

make gen-keys       # generate throwaway test keypairs + sign fixtures (run once on a clean checkout, before `make test`)
make build          # compile the policy to WASM (target/wasm32-wasip1/release/*.wasm)
cargo test --lib    # unit tests (verify_token crypto/logic, native)
make test           # integration tests in a real Flex gateway (Docker)
```

> **`group_id` placeholder.** `Cargo.toml` ships `[package.metadata.anypoint] group_id = "<YOUR_ANYPOINT_ORG_ID>"`.
> For local builds (`make build`, `make test`) replace it with a real Anypoint organization id; the CLI rejects the
> placeholder ("Invalid group-id"). Do not commit your org id back.
>
> **First run must create test keys.** The signing **private** keys are test-only and are
> **not shipped**. `make gen-keys` creates disposable keypairs (`tests/keys/*.pem`) and re-signs the
> fixtures; `make test` also does this automatically if the keys are missing. Never reuse these keys.

### Regenerate test fixtures (if keys change)
```bash
./gen-test-keys.sh                  # new keypairs in tests/keys/
cargo run --example mint_fixtures   # re-mints tests/fixtures/{valid,untrusted}.jws from tests/keys/
```

## Test evidence (2026-11-24)
**Unit (native, `cargo test --lib`):** 53 passed — crypto/logic across Mode A (pinned key),
Mode B (JWKS), and RFC 9421, e.g. `accepts_valid_trusted_signature`, `rejects_untrusted_publisher_key`,
`rejects_expired_token`, `rejects_publisher_claim_mismatch`, `rejects_alg_not_allowed`,
`rejects_malformed_jws`, `config_requires_a_phase`, `observe_mode_does_not_reject`. Run
`make gen-keys` first (generates the test keypairs + fixtures), then `cargo +1.97.0 test --lib`.

**Integration (real `mulesoft/flex-gateway` in Docker, `make test`):** 24 tests across
`tests/{requests,jwks,mcp_flow,phases,rfc9421}.rs` — representative cases:
| Case | Input | Result |
|---|---|---|
| valid trusted JWS | ES256, pinned key, in-date, `publisher=acme-publisher` | **202** (reaches upstream) |
| absent signature | no header | **403** (fail closed) |
| untrusted signature | ES256 signed by a non-trusted key | **403** (rejected) |

Fixtures are **real ES256-signed tokens** (`tests/keys/` + `examples/mint_fixtures.rs`), not stubs.

## Toolchain gotchas (cost real time — carried for the handoff)
1. **Rust version window.** `cargo-anypoint` 1.11 needs rustc **≥1.97**; Rust **1.100** has a `wasm32-wasip1`
   linker regression (`duplicate symbol: _initialize`). Pin **1.97.0** via `rust-toolchain.toml`.
2. **Corporate TLS / cert interception.** The CLI's spawned `yarn`/`cargo` fetches fail with
   *"unable to get local issuer certificate"* until you point them at a CA bundle:
   `yarn config set cafile <macos-roots.pem>`, `export CARGO_HTTP_CAINFO=<pem>`, `NODE_EXTRA_CA_CERTS=<pem>`
   (export macOS roots with `security find-certificate -a -p … > roots.pem`).
3. **PDK plugin name** is `anypoint-pdk-plugin` (installed via `anypoint-cli-v4 plugins:install`).
4. **`pdk-jwt-lib`** supports **RSA (256/384/512)** and **ECDSA (ES256/384)** — not EdDSA. Validators check
   the **signature only**; temporal (`exp`/`nbf`) checks are done in this policy.

## Security notes
- **Fail-closed by default** (invalid config → won't load; missing/bad signature → reject in enforce mode).
- **Demo keys only.** `tests/keys/*private*.pem` are throwaway test keys and are gitignored. The generated
  `registration.yaml` (gateway connection token) is gitignored — never commit/share it.
- Algorithm allowlist defends against alg-confusion/downgrade; publisher-claim binds signature to identity.

## Files
| Path | What |
|---|---|
| `definition/gcl.yaml` | Policy config schema (→ generates `src/generated/config.rs`). |
| `src/lib.rs` | Policy implementation + unit tests. `verify_token()` is the pure, testable core. |
| `tests/requests.rs` | Integration tests (real Flex + mock backend). |
| `tests/keys/`, `tests/fixtures/`, `examples/mint_fixtures.rs` | Test keypairs, signed JWS fixtures, and the minter. |
| `rust-toolchain.toml` | Pins Rust 1.97.0 (see gotcha #1). |

## Official docs
- PDK — https://docs.mulesoft.com/pdk/latest/policies-pdk-overview
- Custom policies on Omni Gateway — https://docs.mulesoft.com/gateway/latest/policies-custom-overview
