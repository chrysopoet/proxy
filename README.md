# spile

Egress relay. The one way a confined program reaches the network: only the hosts a policy allows, secrets put in where the program holds a placeholder, and a record of each crossing that never holds a secret.

Part of the [chrysopoet](https://github.com/chrysopoet) family. Stage: incubating. Built so far: the network rules and the relay ([ADR 0002](docs/adr/0002-the-relay-moves-in.md)); the command is step 3.

## Golden path

Ask the rules, and read the line that would allow a refused host:

```rust
use spile::{Host, HostRule, Rules};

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

It is the core crate's doc test, so `cargo test` runs it.

## Parts

| Crate | Is |
|---|---|
| [`spile`](crates/spile/README.md) | The core: hosts, patterns, secrets, placeholders, decisions and refusals |
| [`spile-relay`](crates/spile-relay/README.md) | The relay on Unix: HTTP, tunnels and HTTPS inspection by the rules |
| [`spile-consumer`](crates/spile-consumer/README.md) | Tests that use the library crates as another product would |

## Decisions

The design is recorded in [`docs/adr/`](docs/adr/). Start with [ADR 0001](docs/adr/0001-spile-product.md).

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`aws-lc-sys`, under `rustls`, builds C with `cmake`. The relay is Unix only.
