# spile

Secret-substituting egress allowlist proxy for sandboxes, containers and CI runners. Lets a confined program reach only policy-allowed hosts, injects credentials outside the guest where the program holds only placeholders, and records every crossing without logging secrets.

Part of the [chrysopoet](https://github.com/chrysopoet) family. The interface may still change.

Stage: public.

## Why spile

- **Denies by default.** A host is reached only when a rule allows it, and any other host is refused and never contacted.
- **Keeps secrets out of the program.** The program holds placeholders, and a secret's value is sent only to the hosts it is bound to.
- **Keeps secrets out of the record.** Each crossing is recorded in order, and no record holds a secret value or a header value.
- **Names the line that would allow a refused host.** A refusal is answered with the policy's hosts line that would allow it.
- **Usable as a library.** Other programs use its rules and its relay directly, with no command in between.

### How it works

The caller gives the rules: the hosts a program may reach, and the secrets, each bound to the hosts it may be sent to, with their values in memory. A policy's network section, in TOML, is read by spile and handed on unchanged by the caller, which adds only the values ([section](crates/spile-toml/README.md)). The rules have no system calls and depend on nothing, and each request is decided by them alone ([rules](crates/spile/README.md)). Plain HTTP goes to port 80 and tunnels to port 443. A refused request is answered at once and not connected.

The relay is the machine side. It listens on a Unix socket, carries the program's requests, and for an inspected HTTPS request presents a certificate authority made for that run. It offers the post-quantum hybrid key exchange X25519MLKEM768 first. Each decision is kept in order, and holds no secret value and no header value ([relay](crates/spile-relay/README.md)).

## Quick start

### Install

You need:

- Rust 1.89 or later.
- `cmake`, which the TLS library uses to build its C code.
- A client that supports an authenticated HTTP proxy for the command. Unix sockets remain available to library callers on Unix.

macOS is the system verified in behaviour.

Add `spile` to your `Cargo.toml` using a pinned Git tag, or clone and build locally:

```toml
[dependencies]
spile = { git = "https://github.com/chrysopoet/spile", tag = "v0.1.0" }
```

```sh
git clone https://github.com/chrysopoet/spile
cd spile
cargo build --workspace
```

### Use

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

From the folder that holds the clone, make a program that asks the rules about two hosts:

```sh
cargo new --quiet check-spile && cd check-spile
cargo add --quiet --path ../spile/crates/spile
cat > src/main.rs <<'EOF'
use spile::{Host, HostRule, Rules};

fn main() -> Result<(), spile::Error> {
    let rules = Rules::new(vec![HostRule::new("*.github.com")?], vec![], vec![])?;

    let api = Host::new("api.github.com")?;
    println!("allowed by: {}", rules.allowing(&api).unwrap_or_default());

    let crates = Host::new("crates.io")?;
    println!("crates.io allowed: {}", rules.decide(&crates, 80, "/api/v1").allowed);
    println!("{}", rules.denied_body(&crates));
    Ok(())
}
EOF
cargo run --quiet
```

```text
allowed by: *.github.com
crates.io allowed: false
{"code":"egress_denied","host":"crates.io","policy_line":"hosts = [\"*.github.com\", \"crates.io\"]"}
```

### Edit a policy

Start with an empty file to allow nothing. The two arrays in `spile_toml::schema()["properties"]` both default to empty. For a useful first rule use `hosts = ["api.example.com"]`. Schema validation checks shape and spelling. Parsing also checks each binding against an exact allowed name, ignoring case.

Use `parse_detailed(text)` for a file and `take(&mut table)` to extract a section alongside other settings. On refusal, fix the reported path (for example `secrets[0].hosts[1]`) and retry with the same table. Only text can supply byte ranges. When you own the table, use `let (settings, network) = spile_toml::split(table);` to validate your settings first, then call `network.validate()`.

### Run a program

Save `hosts = ["api.example.org"]` in `network.toml`. An empty file denies every host.

```sh
cargo build -p spile-cli
target/debug/spile schema
target/debug/spile run --policy network.toml --json -- curl https://api.example.org/
```

Spile sets the child's HTTP and HTTPS proxy variables to a loopback URL with a per-run password. Treat that URL as sensitive. Use `--port N` to select a port. A cooperating client must use the proxy. Use a sandbox to prevent direct connections.

Set each secret in the parent environment under its policy name. The child sees `SPILE_PLACEHOLDER_` followed by that name. For inspected hosts Spile supplies its temporary CA through `SPILE_CA` and common TLS environment variables. Clients that replace their default roots may need a combined trust bundle for uninspected hosts.

By default the child's stdout is unchanged and decisions go to stderr. With `--json`, child output goes to stderr and stdout holds one object with `exit` and `decisions`. Setup errors include `error`. Spile returns the child status, 2 for invalid arguments or policy, or 1 for launch or relay failure. A denied request is recorded even if the child returns success.

### Try a local relay on Unix

Run `cargo test -p spile-consumer --test consumer a_relay` for the [complete example](crates/spile-consumer/tests/consumer.rs). It uses a temporary directory, refuses a request locally and repeats with a fresh socket.

1. Call `Relays::new(folder, prefix).open(&rules)`. Report the returned I/O error and stop on failure. The example uses a regular file as the folder to exercise this case.
2. A successful return means the socket is listening. Connect a Unix stream to `relay.address()`, send the request and read the reply.
3. Read `relay.decisions()` while running. Check each decision's `host` and `allowed` fields. Finish with `relay.close()` for the final record and socket cleanup.

## Explore further

- **Library docs:** `cargo doc --no-deps --open` in the clone. For command help run `spile --help`.
- **Decisions:** [`docs/adr/`](docs/adr/), starting with [ADR d4ka](docs/adr/2026-12-09-124412-d4ka-spile-the-egress-relay-as-its-own-product.md).
- **Crates:** in [`crates/`](crates/): [`spile`](crates/spile/README.md) the core, [`spile-relay`](crates/spile-relay/README.md) the Unix relay, [`spile-toml`](crates/spile-toml/README.md) the network section in TOML, and [`spile-consumer`](crates/spile-consumer/README.md) the tests that use the libraries as another product would.

## License

Dual-licensed under MIT or Apache-2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
