+++
id = "chrysopoet/proxy/network-policy"
area = "interfaces"
needs = ["chrysopoet/proxy/egress-relay"]

[[claim]]
id = "c1"
text = "A full section is read in the order written: host names, patterns and *, and secrets with their hosts, which give the rules once their values are given"
check = "test crates/poet-proxy-toml/tests/section.rs::a_full_section_is_read_in_order_and_means_what_it_says"

[[claim]]
id = "c2"
text = "A host entry that is not a name, a *.name pattern or * is refused as BadHost with the entry as written"
check = "test crates/poet-proxy-toml/tests/section.rs::a_host_entry_is_a_name_a_suffix_pattern_or_any_host_and_nothing_else"

[[claim]]
id = "c3"
text = "A secret bound to a pattern, to * or to something not a host name is refused as BadHost"
check = "test crates/poet-proxy-toml/tests/section.rs::a_secret_is_bound_to_names_only"

[[claim]]
id = "c4"
text = "A secret bound to a host that no name entry of hosts holds is refused as BindingOutsideHosts, even when a pattern or * allows the host"
check = "test crates/poet-proxy-toml/tests/section.rs::a_secret_bound_to_a_host_that_is_not_allowed_is_refused"

[[claim]]
id = "c5"
text = "A secret name that is not letters, digits and _ is refused as BadSecretName"
check = "test crates/poet-proxy-toml/tests/section.rs::a_bad_secret_name_is_refused"

[[claim]]
id = "c6"
text = "A value of the wrong kind, a secret without name or hosts, an unknown key or a TOML syntax error is Syntax, and its text names the place"
check = "test crates/poet-proxy-toml/tests/section.rs::a_value_of_the_wrong_shape_is_a_syntax_error_that_says_where"

[[claim]]
id = "c7"
text = "take preserves the policy on refusal and split separates owned keys before validation"
check = "test crates/poet-proxy-toml/tests/section.rs::take_preserves_the_policy_on_refusal_and_split_partitions_it"

[[claim]]
id = "c8"
text = "The schema and the parser accept and refuse the same 4,096 generated sections, but for a secret bound outside hosts, which only the parser can see"
check = "test crates/poet-proxy-toml/tests/properties.rs::the_schema_and_the_parser_accept_and_refuse_the_same_sections"

[[claim]]
id = "c9"
text = "take answers as parse does for the section's keys, on 4,096 generated sections among a caller's keys"
check = "test crates/poet-proxy-toml/tests/properties.rs::take_answers_as_parse_does_for_the_sections_keys"

[[claim]]
id = "c10"
text = "20,000 changed sections never panic the parser, and each it accepts is a section the core makes again"
check = "test crates/poet-proxy-toml/tests/properties.rs::a_changed_section_never_panics_the_parser"

[[claim]]
id = "c11"
text = "Another product, with the library crates alone, hands on its parsed policy unchanged, keeps its own keys and gives the secrets' values"
check = "test crates/poet-proxy-consumer/tests/section.rs::a_product_passes_the_section_on_and_keeps_its_own_keys"

[[claim]]
id = "c12"
text = "Only poet-proxy-toml takes toml and serde (and only poet-proxy-toml and poet-proxy-cli take serde_json); the core still depends on nothing"
check = "test crates/poet-proxy-consumer/tests/architecture.rs::only_the_toml_format_takes_the_toml_and_serde_crates"

[[claim]]
id = "c13"
text = "The core checks the secret names of a section, in order, before the hosts they are bound to"
check = "test crates/poet-proxy/src/section.rs::names_are_checked_before_hosts"
+++
# TOML Network Policy Section and Schema

## Current State

`poet-proxy` owns the single canonical format, parser, and JSON Schema for network policy sections (`hosts` and `[[secrets]]`) so callers never duplicate host-matching or policy-parsing logic.

- **Policy format:** `hosts` lists exact host names (case-insensitive, up to 253 chars), `*.name` suffix patterns, or `*`. Each `[[secrets]]` entry specifies `name` (`[A-Za-z0-9_]+`) and `hosts` (exact host names that must also appear as exact entries in `hosts`, not merely covered by a wildcard). Secret values are never stored in policy files; omitting both keys denies all egress; unknown keys are rejected.
- **Core vs adapter split:** `poet_proxy::NetworkSection` validates secret names in order before bound hosts, and builds `Rules` via `into_rules(secrets)` without touching any parsing crate. `poet-proxy-toml` provides `parse(&str)` / `parse_detailed(&str)` for standalone policy files, `take(&mut toml::Table)` (extracting network keys only on success and leaving the table intact on value-free path diagnostics), `split(toml::Table)` (partitioning caller keys from network input before validation), and `schema()` (JSON Schema for embedding).
- **Deterministic validation order:** Shape of both keys, host entries, secret host entries, secret names, then cross-checking bindings against `hosts` — ensuring no caller secret store is ever queried for an invalid secret name or malformed section.
- **Error identity:** `poet_proxy_toml::Error` wraps `Syntax` (location/field path) or `Rule(poet_proxy::Error)` without adding variants to `poet_proxy::Error`.

## Rationale & Trade-offs

- **Operating on parsed `toml::Table` (`toml` 0.8) instead of re-parsing raw text:** Callers parse their unified policy file once, preserve unknown-key rejection for their own fields, and never hardcode `poet-proxy`'s key list. The trade-off is sharing `toml` major version `0.8` across caller boundaries and reporting field paths rather than line/column numbers when extracting from a pre-parsed table.
- **Separate `poet-proxy-toml` adapter crate:** Keeps `toml`, `serde`, and `serde_json` out of the zero-dependency `poet-proxy` core so callers using rules or relays without TOML do not pull serialization crates.
- **Validate whole section before secret lookup:** Prevents probing secret stores with malformed names, though a policy with multiple faults now reports rule/syntax errors ahead of `SecretMissing`.

## Verification

- Section ordering, host/secret validation rules, `take`/`split` preservation, and syntax diagnostics are tested in `crates/poet-proxy-toml/tests/section.rs` and `crates/poet-proxy/src/section.rs`.
- Property and deterministic mutation fuzz tests (4,096 schema-vs-parser and `take`-vs-`parse` cases, 20,000 mutated inputs) run in `crates/poet-proxy-toml/tests/properties.rs`.
- Consumer table handoff and crate-dependency isolation (`toml`/`serde` restricted to `poet-proxy-toml`, `serde_json` to `poet-proxy-toml` and `poet-proxy-cli`) are verified in `crates/poet-proxy-consumer/tests/`.
