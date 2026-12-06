# Development Standards — PDK Custom Policies

This document defines the coding standards, compliance rules, and best practices
that apply to every policy in this repository. It is enforced by the tooling files
(`rustfmt.toml`, `Cargo.toml [lints]`, `llvm-cov.toml`) and checked in CI.

For the canonical PDK reference, install the [P4A PDK skills](https://github.com/P4A-Policies-for-Agents/omni-gateway-pdk-skills)
in Claude Code and use them when writing or reviewing policy code.

---

## 1. Formatting

**Tool:** `cargo fmt`  
**Config:** `rustfmt.toml` (in this repo)  
**Check:** `cargo fmt --check` — must pass with zero diffs before merging.

Key settings (see `rustfmt.toml`):
- `max_width = 100` — maximum line length
- `use_small_heuristics = "Max"` — consistent function call formatting
- `edition = "2021"` — matches `Cargo.toml`

---

## 2. Lints

**Tool:** `cargo clippy`  
**Config:** `Cargo.toml [lints]` section  
**Check:** `cargo clippy --all-targets` — must produce zero warnings before merging.

Key lint levels (see `Cargo.toml`):
- `unwrap_used = "warn"` — prefer `?` or explicit error handling on the request path; a panic in a policy is fatal to the gateway worker
- `expect_used = "warn"` — same rationale; include a message if `expect` is genuinely infallible
- `cognitive_complexity = "warn"` — keep each function focused
- `unused_self = "warn"` — keep the public API surface lean

**Acceptable `unwrap` uses:** known-valid constants parsed as types (e.g. `EntityTypeName`); never on user input or network data.

---

## 3. Code coverage

**Tool:** `cargo llvm-cov`  
**Config:** `llvm-cov.toml` (in this repo)  
**Threshold:** 80 % line coverage, excluding generated code and test files.

Run:
```bash
# Full report
cargo +1.97.0 llvm-cov --all-targets --ignore-filename-regex 'src/generated/.*|tests/.*'

# Check threshold only
cargo +1.97.0 llvm-cov --all-targets --fail-under-lines 80 \
    --ignore-filename-regex 'src/generated/.*|tests/.*'
```

Coverage targets:
- Every `Settings::from` error path must have a unit test.
- Every enforcement decision branch (allow/deny/observe) must be exercised by pdk-unit tests.
- Error paths in key helper functions (`read_claim_path`, JWKS parsing, signature verification) must be covered.

---

## 4. `lib.rs` file structure

Follow the layout from [pdk-coding-best-practices](https://github.com/P4A-Policies-for-Agents/omni-gateway-pdk-skills/tree/main/skills/pdk-coding-best-practices):

```
1. Copyright header (one-line comment)
2. //! module-level doc comment
3. mod declarations
4. External crate imports
5. PDK imports
6. Local (crate) imports
7. Constants (pub(crate) or private)
8. Types / structs / enums
9. impl blocks
10. Filter functions  (request_filter, response_filter)
11. Helper functions
12. #[entrypoint] configure function
13. #[cfg(test)] mod tests
```

---

## 5. Policy violation reporting

Every policy that **denies or rejects** a request **must** report a policy violation to
Anypoint Monitoring using the PDK violation API. This is how the platform surfaces
security events in the monitoring dashboard.

### How to inject and use `PolicyViolations`

Add `PolicyViolations` as a parameter to the `configure` function (injected automatically):

```rust
use pdk::policy_violation::PolicyViolations;

#[entrypoint]
pub async fn configure(
    launcher: Launcher,
    Configuration(bytes): Configuration,
    policy_violations: PolicyViolations,
) -> Result<()> {
    // ...store in Rc<Settings>...
    let settings = Rc::new(Settings {
        // ...
        policy_violations: Rc::new(policy_violations),
    });
    // ...
}
```

Call on the deny path in `request_filter`. Prefer the client-app variant when a
client identity is available from the JWT claims:

```rust
// When client_id is available from claims:
s.policy_violations
    .generate_policy_violation_for_client_app(client_name, client_id);

// When no client identity is available:
s.policy_violations.generate_policy_violation();
```

**Key behaviors (from the PDK):**
- Reporting a violation does **not** reject the request; use `Flow::Break` for that.
- Only **one** violation is active per request; a second call overrides the first.
- Violations appear in **Anypoint Monitoring**; they are not surfaced to the caller.

### Which events to report

| Event | Report? |
|---|---|
| `tools/call` denied (enforce mode) | ✅ Yes — with client_id if available |
| `tools/call` denied (observe mode) | ❌ No — just log; observe mode is non-enforcement |
| Signature verification failure | ✅ Yes — with publisher name as client |
| SVID verification failure | ✅ Yes |
| Config load failure | ❌ No — `configure` returns `Err`, policy never loads |
| `tools/list` filtered (no denial) | ❌ No — filtering is not a denial |

---

## 6. Logging

Follow [pdk-policy-logging](https://github.com/P4A-Policies-for-Agents/omni-gateway-pdk-skills/tree/main/skills/pdk-policy-logging). Key rules:

**Never log sensitive data:**
- Do NOT log JWT claim values, token strings, or the full claims map.
- Do NOT log the raw `Authorization` header value.
- Do NOT log signing keys, PEM content, or config bytes.
- Log presence, length, or claim key names — never the values.

```rust
// BAD — leaks claim values:
logger::warn!("DENIED: claims={claims:?}");

// GOOD — enough to debug, nothing sensitive:
logger::warn!("DENIED: tool='{tool}', matched claim keys={:?}", claim_keys_matched);
```

**Log level guidance:**
- `info!` — policy loaded, decision allowed
- `warn!` — decision denied, policy violation
- `error!` — unexpected error, policy cannot process request

**Generated Cedar text** (`cedar_text()`) must not be logged at `info` on every load — log it at `debug` or only on first load, since it may expose rule structure.

---

## 7. Security checklist (from pdk-security-best-practices)

Before shipping or merging a policy:

- [ ] Every secret field in `gcl.yaml` is marked with `"security:sensitive"`.
- [ ] No `{:?}` formatting on types that hold secrets or claims.
- [ ] No secrets, keys, or token values in `logger::*!` calls.
- [ ] Error responses to callers contain generic messages only.
- [ ] `config-parse` failures do not echo config bytes.
- [ ] All network-fetched bodies have a size cap.
- [ ] `unwrap()`/`expect()` is absent from the request path (or justified with a comment).
- [ ] `cargo fmt --check` passes.
- [ ] `cargo clippy --all-targets` passes with zero warnings.
- [ ] `cargo llvm-cov` reports ≥ 80 % line coverage.
- [ ] Policy violations are reported on deny paths.

---

## 8. Build and release

```bash
# Format
cargo +1.97.0 fmt

# Lint
cargo +1.97.0 clippy --all-targets -- -D warnings

# Unit tests
cargo +1.97.0 test --lib

# Integration tests (pdk-unit, requires tests/config/registration.yaml)
cargo +1.97.0 test

# Coverage (threshold: 80%)
cargo +1.97.0 llvm-cov --all-targets \
    --fail-under-lines 80 \
    --ignore-filename-regex 'src/generated/.*|tests/.*'

# Build WASM + GCL artifacts
make build

# Publish dev snapshot
make publish --client_id $ANYPOINT_CLIENT_ID --client_secret $ANYPOINT_CLIENT_SECRET

# Publish release
make release --client_id $ANYPOINT_CLIENT_ID --client_secret $ANYPOINT_CLIENT_SECRET
```
