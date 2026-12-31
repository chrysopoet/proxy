# poet-proxy-consumer

A stand-in for a product that confines programs. It has no code: its tests are the code. They use the library crates [`poet-proxy`](../poet-proxy/README.md), [`poet-proxy-relay`](../poet-proxy-relay/README.md) and [`poet-proxy-toml`](../poet-proxy-toml/README.md) only.

| Test | Checks |
|---|---|
| `consumer.rs` | Make rules, read a decision and an error by its variant; open a relay, see a host refused with the policy line, and read the decision back |
| `section.rs` | Parse a policy once, hand its network section on unchanged, keep the other keys, give the secrets' values, and decide on an error's variant |
| `architecture.rs` | The dependency rule: the core and the consumer depend on nothing, the relay and the TOML format on the core only; only the relay takes the TLS crates, and only the TOML format `toml` and `serde`; no `unsafe`; every library crate warns on missing docs |
| `golden_path.rs` | The main README's example is the core crate's doc test |
