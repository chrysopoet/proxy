+++
id = "chrysopoet/spile/egress-relay"
area = "product"

[[claim]]
id = "c1"
text = "Unix and loopback clients can subscribe to allowed and denied decisions before closing the relay, in snapshot order."
check = "test crates/spile-testkit/tests/listeners.rs::listener_contract"

[[claim]]
id = "c2"
text = "A local Git client sends a Basic password or a Bearer placeholder through the relay and only the bound origin receives the value."
check = "test crates/spile-testkit/tests/git.rs::git_headers"

[[claim]]
id = "c3"
text = "CLI fixtures cover allowed and denied destinations, malformed policy and consistency between help, schema and exit codes."
check = "test crates/spile-cli/tests/command.rs::command_contract"

[[claim]]
id = "c4"
text = "A composed lookup identifies the operation, contacts only the granted origin and returns no credential."
check = "test crates/spile-testkit/tests/operations.rs::composed_lookup"

[[claim]]
id = "c5"
text = "An attempted read with no final response prevents pure reuse and is never dispatched on resume."
check = "test crates/spile-testkit/tests/operations.rs::disconnect_and_resume"

[[claim]]
id = "c6"
text = "A changed client image, wrong endpoint, write or different operation cannot use a pinned metadata grant."
check = "test crates/spile-testkit/tests/operations.rs::pinned_request"

[[claim]]
id = "c7"
text = "Inspection can deny a valid read but cannot widen a grant or leak a diagnostic."
check = "test crates/spile-testkit/tests/operations.rs::narrow_only"

[[claim]]
id = "c8"
text = "Offline replay identifies the effective source line, shadowed matches and newly permitted traced destinations."
check = "test crates/spile-toml/tests/preview.rs::replay"

[[claim]]
id = "c9"
text = "A redirect, changed port or policy revision and revocation cannot send a credential to a second listener."
check = "test crates/spile-testkit/tests/operations.rs::destination_scope"

[[claim]]
id = "c10"
text = "Required CONNECT routing correlates redacted tunnel outcomes and cannot fall back to a direct connection."
check = "test crates/spile-testkit/tests/operations.rs::proxy_route"
+++
# Standalone Secret-Substituting Egress Relay

## Current State

`spile` is a standalone egress allowlist relay and CLI (`spile run`, `spile schema`) that governs outbound HTTP/HTTPS access for confined or cooperating programs. It denies all hosts by default, substitutes in-memory secrets only for explicitly bound destinations while programs hold opaque placeholders, inspects HTTPS solely for secret-bound hosts using a per-run certificate authority, and records every crossing without logging secret or header values.

### Core Rules, Listeners, and CLI

- **Zero-dependency core (`spile`):** Owns `Host`, `HostRule` (exact host, `*.suffix`, or `*`), `is_public` (rejecting private/non-public targets), `Secret`, `SecretBinding`, `NetworkSection`, `Rules`, `Decision`, and `Tunnel`. Placeholder prefixes are caller-supplied (`placeholder(prefix, name)`). Refusals return a stable error code and the exact `hosts = [...]` policy line that would permit the destination. Errors carry constant identities (`BadHost`, `BadSecretName`, `SecretEmpty`, `BindingOutsideHosts`, `SecretMissing`).
- **Relay listeners (`spile-relay`):** Provides `Relays::loopback` (authenticated IPv4 localhost with per-run proxy password on all targets) and `Relays::open` (Unix domain socket on Unix), both exposing `subscribe`, `decisions`, `trust_anchor`, and `close`. TLS runs on `aws-lc-rs`, preferring post-quantum hybrid key exchange (`X25519MLKEM768`).
- **One-shot composed lookups:** Exposes a host-controlled HTTPS `HEAD` metadata lookup that checks both destination and credential grants before connecting, verifies TLS, never follows redirects or retries implicitly, returns only scoped identifiers and status (no headers or body), prevents reuse/replay after incomplete reads, and correlates required `CONNECT` tunnel outcomes without direct-connection fallback.
- **CLI (`spile-cli`):** `spile run --policy FILE [--port N] [--json] -- PROGRAM [ARGS...]` starts a loopback relay, injects proxy URLs, `SPILE_PLACEHOLDER_<NAME>`, and `SPILE_CA`, reads secret values strictly from named parent environment variables (never flags), and reports ordered decisions. Exits with the child's status, `2` for invalid arguments/policy, or `1` for relay/launch errors.
- **Crate boundaries:** `spile` has no dependencies; `spile-relay` and `spile-toml` depend only on `spile`; only `spile-relay` takes TLS crates and only `spile-toml` takes `toml`/`serde`; `spile-testkit` holds fake upstreams and listener/operation contracts; `spile-consumer` runs library-only integration tests.

## Rationale & Trade-offs

- **Standalone relay library + CLI rather than sandbox-internal code:** Separating egress policy and credential substitution from any specific sandbox lets both sandboxes and host-side tools share a single allowlist matcher, policy schema, and audit record. Host-port and host-socket grants stay outside `spile` because they are sandbox-specific.
- **Caller-managed secret storage and placeholder prefixes:** `spile` holds secrets only in memory for a run and stores nothing on disk, avoiding OS keychain management while letting callers choose their own placeholder conventions.
- **Narrow metadata lookup without body/header passthrough:** Returning response bodies or headers from composed lookups risks reflecting injected credentials; callers needing full bodies use the general proxy interface.
- **Enforcement boundary on the host:** Used standalone on a host, `spile` guards cooperating clients via proxy environment variables; preventing bypass requires pairing it with a network-confining sandbox, though placeholders protect secrets from leaking regardless.

## Verification

- Listener subscription/snapshot ordering, Git Basic/Bearer credential isolation, and composed lookup/redirect/revocation/CONNECT-routing invariants are tested in `crates/spile-testkit/tests/` (`listeners.rs`, `git.rs`, `operations.rs`).
- CLI policy enforcement, schema/help parity, and exit codes are verified in `crates/spile-cli/tests/command.rs`.
- Offline policy replay (`preview.rs`) and library-only/dependency-boundary invariants are verified in `crates/spile-toml/tests/` and `crates/spile-consumer/tests/`.
