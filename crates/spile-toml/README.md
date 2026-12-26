# spile-toml

Call `preview(proposed_text, &decisions)` to replay the host policy offline. Each effect reports the winning line and shadowed matches, the observed decision and proposed permission. New permissions cover only traced destinations. A known private address or blocked port stays blocked. No DNS, credential lookup or policy write occurs.

The network section of a policy in TOML: read, checked into the core's `NetworkSection`, and described by its JSON Schema ([ADR 8w8w](../../docs/adr/2026-12-14-142318-8w8w-the-network-section-its-format-and-a-parser-that-takes-it-fr.md)). It depends on the core [`spile`](../spile/README.md), `toml`, `serde` and `serde_json`, and on no other spile crate.

## The section

```toml
hosts = ["crates.io", "*.github.com"]   # a name, *.name for every host under name, or *

[[secrets]]
name = "CRATES_TOKEN"                   # letters, digits and _
hosts = ["crates.io"]                   # names that hosts holds; the value is not here
```

Both keys may be left out; the section then allows nothing. `schema()` gives every rule but one: a secret's hosts are names that `hosts` holds.

## Interface

For editing use `parse_detailed` (standalone) or `take` (embedded). Both give typed reasons and field paths without input values. The former uses `toml_edit` for byte ranges when available. The latter preserves all keys on failure so a caller can repair and retry.

| Item | Is |
|---|---|
| `take(&mut toml::Table)` | Removes only a valid section. Leaves the entire policy unchanged on refusal |
| `split(toml::Table)` | Returns the caller's settings and an owned section. Call `validate()` on the section when ready |
| `parse(&str)` | Reads a file that is the section alone; any other key is refused, with its line and column |
| `schema()` | The section's JSON Schema, draft 2020-12; a caller puts its two `properties` into its own schema |
| `Error` | `Syntax` (not TOML of the section's shape; the text says where) or `Rule` (the core's `BadHost`, `BadSecretName` or `BindingOutsideHosts`) |

The checks run in this order: the shape of both keys, the host entries, each secret's hosts, the secrets' names, then each secret's hosts against `hosts`. The secrets' values are the caller's: `NetworkSection::into_rules` takes them, and a missing one is `SecretMissing`. `take` reads the caller's `toml::Table`, so a caller uses `toml` 0.8 too.

## Tests

`tests/snapshot.rs`: the schema matches `tests/snapshots/schema.json`, so a change to it shows in review. `tests/section.rs`: what is accepted, each refusal by its identity, and what `take` leaves. `tests/properties.rs`, with a fixed seed: the schema and the parser accept and refuse the same 4,096 generated sections, `take` answers as `parse` does, and 40,000 changed and random texts never panic the parser.
