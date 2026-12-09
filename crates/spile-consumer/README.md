# spile-consumer

A stand-in for a product that confines programs. It has no code: its tests are the code. They use the library crates [`spile`](../spile/README.md) and [`spile-relay`](../spile-relay/README.md) only.

| Test | Checks |
|---|---|
| `consumer.rs` | Make rules, read a decision and an error by its variant; open a relay, see a host refused with the policy line, and read the decision back |
| `architecture.rs` | The dependency rule: the core and the consumer depend on nothing, the relay on the core only; only the relay takes the TLS crates; no `unsafe`; every library crate warns on missing docs |
| `golden_path.rs` | The main README's example is the core crate's doc test |
