<p align="center"><img src="docs/emblem.svg" alt="Chrysopoet Proxy emblem" width="96"></p>

# Chrysopoet Proxy (`poet-proxy`)

Secret-substituting egress allowlist proxy for sandboxes, containers, and CI runners. Lets a confined program reach only policy-allowed hosts, injects credentials outside the guest where the program holds only placeholders, and records every crossing without logging secrets.

Track: Start here (standalone CLI & Rust library). Part of the [chrysopoet](https://github.com/chrysopoet) family. Stage: public.

## Why Chrysopoet Proxy

- **Denies by default.** Only policy-allowed hosts are contacted; every other host is refused with the exact `hosts = [...]` line that would allow it.
- **Keeps secrets out of the program and logs.** Programs hold opaque `POET_PROXY_PLACEHOLDER_*` tokens; real values are injected in memory only for bound origins and never recorded.
- **Post-quantum inspected TLS when needed.** Plain tunnels stay unread; HTTPS is inspected only for secret-bound hosts using a per-run in-memory CA and `X25519MLKEM768` first.
- **Zero-config CLI and modular Rust libraries.** Run immediately with `--allow`, graduate to TOML policies, or embed the zero-dependency rule core and relay directly.

## Quick start

### Install

Install via Homebrew (either the unified `poet` CLI or the standalone binary):

```sh
brew install chrysopoet/tap/poet
# or standalone:
brew install chrysopoet/tap/poet-proxy
```

Or build from source (requires Rust 1.89+ and `cmake` for TLS; macOS is verified):

```sh
git clone https://github.com/chrysopoet/proxy
cd proxy
cargo build --workspace
```

As a Rust library, add `poet-proxy` to `Cargo.toml`:

```toml
[dependencies]
poet-proxy = { git = "https://github.com/chrysopoet/proxy", tag = "v0.2.0" }
```

### Use

Allow one host with zero configuration (`poet proxy` or standalone `poet-proxy`):

```sh
poet proxy run --allow api.openai.com -- curl https://api.openai.com
# standalone binary:
poet-proxy run --allow api.openai.com -- curl https://api.openai.com
```

Or embed the zero-dependency policy core directly in Rust:

```rust
use poet_proxy::{Host, HostRule, Rules};

let rules = Rules::new(vec![HostRule::new("*.github.com")?], vec![], vec![])?;
let api = Host::new("api.github.com")?;
assert_eq!(rules.allowing(&api).as_deref(), Some("*.github.com"));

// A refused host is answered with the line that would allow it.
let crates = Host::new("crates.io")?;
assert!(!rules.decide(&crates, 80, "/api/v1").allowed);
assert_eq!(
    rules.denied_body(&crates),
    r#"{"code":"egress_denied","host":"crates.io","policy_line":"hosts = [\"*.github.com\", \"crates.io\"]"}"#
);
```

## Explore further

- **Go further with policy files:** define `hosts` and `[[secrets]]` in TOML ([`poet-proxy-toml`](crates/poet-proxy-toml/README.md)) and run `poet-proxy run --policy network.toml --json -- <cmd>`.
- **Go further with Keychain secret placeholders:** bind credentials via environment or OS keychain wrappers so the child sees only `POET_PROXY_PLACEHOLDER_<NAME>` and `POET_PROXY_CA` ([`poet-proxy-relay`](crates/poet-proxy-relay/README.md), [open keychain question](docs/questions.toml)).
- **Go further with network confinement:** pair with [`chrysopoet/sandbox`](https://github.com/chrysopoet/sandbox) to prevent direct bypasses, and see end-to-end recipes in [`chrysopoet/examples`](https://github.com/chrysopoet/examples).
- **Crates & architecture:** [`poet-proxy`](crates/poet-proxy/README.md), [`poet-proxy-relay`](crates/poet-proxy-relay/README.md), [`poet-proxy-toml`](crates/poet-proxy-toml/README.md), [`poet-proxy-cli`](crates/poet-proxy-cli/README.md), [`poet-proxy-consumer`](crates/poet-proxy-consumer/README.md), and ADRs in [`docs/adr/`](docs/adr/).

## License

Dual-licensed under MIT or Apache-2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
