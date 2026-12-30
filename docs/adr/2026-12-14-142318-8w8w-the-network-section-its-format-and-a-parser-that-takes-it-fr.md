+++
id = "chrysopoet/spile/8w8w"
area = "interfaces"
needs = ["chrysopoet/spile/d4ka"]

[[claim]]
id = "c1"
text = "A full section is read in the order written: host names, patterns and *, and secrets with their hosts, which give the rules once their values are given"
check = "test crates/spile-toml/tests/section.rs::a_full_section_is_read_in_order_and_means_what_it_says"

[[claim]]
id = "c2"
text = "A host entry that is not a name, a *.name pattern or * is refused as BadHost with the entry as written"
check = "test crates/spile-toml/tests/section.rs::a_host_entry_is_a_name_a_suffix_pattern_or_any_host_and_nothing_else"

[[claim]]
id = "c3"
text = "A secret bound to a pattern, to * or to something not a host name is refused as BadHost"
check = "test crates/spile-toml/tests/section.rs::a_secret_is_bound_to_names_only"

[[claim]]
id = "c4"
text = "A secret bound to a host that no name entry of hosts holds is refused as BindingOutsideHosts, even when a pattern or * allows the host"
check = "test crates/spile-toml/tests/section.rs::a_secret_bound_to_a_host_that_is_not_allowed_is_refused"

[[claim]]
id = "c5"
text = "A secret name that is not letters, digits and _ is refused as BadSecretName"
check = "test crates/spile-toml/tests/section.rs::a_bad_secret_name_is_refused"

[[claim]]
id = "c6"
text = "A value of the wrong kind, a secret without name or hosts, an unknown key or a TOML syntax error is Syntax, and its text names the place"
check = "test crates/spile-toml/tests/section.rs::a_value_of_the_wrong_shape_is_a_syntax_error_that_says_where"

[[claim]]
id = "c7"
text = "take preserves the policy on refusal and split separates owned keys before validation"
check = "test crates/spile-toml/tests/section.rs::take_preserves_the_policy_on_refusal_and_split_partitions_it"

[[claim]]
id = "c8"
text = "The schema and the parser accept and refuse the same 4,096 generated sections, but for a secret bound outside hosts, which only the parser can see"
check = "test crates/spile-toml/tests/properties.rs::the_schema_and_the_parser_accept_and_refuse_the_same_sections"

[[claim]]
id = "c9"
text = "take answers as parse does for the section's keys, on 4,096 generated sections among a caller's keys"
check = "test crates/spile-toml/tests/properties.rs::take_answers_as_parse_does_for_the_sections_keys"

[[claim]]
id = "c10"
text = "20,000 changed sections never panic the parser, and each it accepts is a section the core makes again"
check = "test crates/spile-toml/tests/properties.rs::a_changed_section_never_panics_the_parser"

[[claim]]
id = "c11"
text = "Another product, with the library crates alone, hands on its parsed policy unchanged, keeps its own keys and gives the secrets' values"
check = "test crates/spile-consumer/tests/section.rs::a_product_passes_the_section_on_and_keeps_its_own_keys"

[[claim]]
id = "c12"
text = "Only spile-toml takes toml, serde and serde_json; the core still depends on nothing"
check = "test crates/spile-consumer/tests/architecture.rs::only_the_toml_format_takes_the_toml_and_serde_crates"

[[claim]]
id = "c13"
text = "The core checks the secret names of a section, in order, before the hosts they are bound to"
check = "test crates/spile/src/section.rs::names_are_checked_before_hosts"
+++
# The network section: its format, and a parser that takes it from the caller's TOML table

## Context

[ADR d4ka](2026-12-09-124412-d4ka-spile-the-egress-relay-as-its-own-product.md) makes spile the only place that decides which hosts a program may reach, and the owner of the network section's format. Host matching is spile's. The parser of the section is not: another product reads the section from its policy with a parser of its own, and builds spile's rules from the strings.

What that product's policy is, read on 2026-12-14 from its code:

- **One TOML file,** parsed once with `toml` 0.8, which refuses a key it does not know. The section is two of its top-level keys, `hosts` and `[[secrets]]`, among the product's own keys.
- **The section's rules** are spile's already (`HostRule::new`, `Host::new`, `Secret::new`, `Rules::new`), so its refusals carry spile's errors. A key of the wrong kind, a secret without `name` or `hosts`, or a key a secret does not have is a syntax error with its place.
- **A secret's value** is looked up in the product's own store by name, before the name is checked.

## Current State

### The format

The section is the format in use today, unchanged:

- `hosts`: a list of host entries. An entry is a host name (letters, digits, `-` and `.`, compared without case), `*.name` (every host under `name`, not `name` itself) or `*` (every host).
- `[[secrets]]`: each with `name` (letters, digits and `_`) and `hosts`, the host names its value may be sent to, each a name entry of `hosts`. A secret's value is never in the policy.
- Both keys may be left out, and the section then allows nothing. Any other key in a secret, and any other key in a file that is the section alone, is refused.

### Where it lives

- **The core holds the section as a type, `NetworkSection`:** the host entries and the bindings, without values, so a caller can read and show it before it asks a secret store. `NetworkSection::new` checks the secrets' names and that each is bound to name entries; `into_rules(secrets)` takes the values the caller gives, and a missing one is `SecretMissing`. The core still depends on nothing.
- **The TOML is an adapter, `spile-toml`:** `take(&mut toml::Table)` removes `hosts` and `secrets` from a policy the caller has parsed and reads them; `parse(&str)` reads a file that is the section alone; `schema()` is the section's JSON Schema, from which a caller takes the two properties into its own.
- **A parsed table, not text.** The section sits among the caller's keys in one file. With the table, the caller parses its file once, hands spile the result unchanged, and reads what is left with its own refusal of unknown keys; it names none of the section's keys, so a key spile adds later changes no caller. `take` removes the network keys only on success. A refusal returns a value-free diagnostic with the field path and leaves the table unchanged for retry. A caller that owns the policy uses `split(table)` to separate its settings from the network section without validation or cloning, checks its own settings first and calls `SectionInput::validate` to obtain the original typed rule errors. Spile owns the key list in both paths.
- **Errors keep their identity.** `spile_toml::Error` is `Syntax` (not TOML of the section's shape; the text says where) or `Rule`, with the core's `BadHost`, `BadSecretName` or `BindingOutsideHosts`. The core's `Error` gains no variant, so a caller's exhaustive match on it still holds.

### The refusals

- **Each fault on its own gives the refusal it gives today:** the same variant with the same text of the entry or name.
- **The whole section is checked before any value is asked for,** in this order: the shape of both keys, the host entries, each secret's hosts, the secrets' names, then each secret's hosts against `hosts`. A secret store is never asked about a name that is not valid, or for a section that is refused. So a policy with two faults may be refused for another of them than before: a secret with a bad name and no value is `BadSecretName`, not `SecretMissing`.
- **Shape errors read from the caller's table name the key** (``in `secrets` ``), not a line and column, since a parsed table keeps no places. `parse` gives the line and column.
- **The schema is spile's.** It states every rule but one, which a schema cannot compare: a secret's hosts are names that `hosts` holds. A test checks that the schema and the parser accept and refuse the same generated sections. A host name of 254 or 255 characters is refused by both.
- **The secret store is the caller's,** and so is its refusal when a value cannot be read.

### Tests and dependencies

- **Tests:** the refusals by their identity; the schema against the parser on 4,096 generated sections; `take` against `parse`; 20,000 changed sections and 20,000 random texts that never panic the parser. The seed is fixed, so the runs are the same, and all are in the local 5-minute group. A coverage-guided fuzzer needs a nightly toolchain, which the machine does not have.
- **`toml` 0.8,** not the newest major: the interface carries its `Table`, so `spile-toml` and its caller must share a major, and the caller uses 0.8. Moving to a later one is a change in both.
- **What ships:** `spile-toml` brings 19 crates (`toml`, `serde`, `serde_json` and theirs); the workspace ships 59 instead of 40. A caller that takes only the core or the relay ships none of them. The caller of today ships all of them already.

## Consequences

**Positive**
- The section has one parser and one schema, both spile's; a caller keeps none, and its own format knows nothing of the section's keys.
- A section is checked whole, and shown, before any secret is read.
- spile's own command reads the same section with `parse`.

**Negative**
- The caller's `toml` major is tied to spile's.
- Shape errors from a caller's table name a key, not a line.
- A policy with two faults may report the other one first.

## Alternatives considered

- **The policy's text, read by spile for its keys.** No `toml` type in the interface and no tie of versions, but the file is parsed twice, and the caller must accept and skip the section's keys by name, so a new key of the section changes every caller. Rejected.
- **The section under a `[network]` table, passed as its own text.** Changes the format of every policy, and a caller cannot hand on a part of its text without parsing it. Rejected.
- **The parser in the core.** One crate fewer, but the core would take a TOML parser and no longer depend on nothing, for every user of the rules alone. Rejected.
- **`serde::Deserialize` on the core's types,** embedded in the caller's own struct. The core would take `serde`; an embedded struct cannot be flattened into a caller's struct that refuses unknown keys; and a rule's error would become text inside the caller's error, losing its identity. Rejected.
- **New variants of the core's `Error`.** One error type for callers, but every exhaustive match of a caller breaks. Rejected.
- **The order the caller has today,** a secret's value before its name. Asks a secret store with a name that may not be valid. Rejected.
- **`toml` 1.x.** The newest, but the caller uses 0.8, and two versions would make two `Table` types. Rejected while the caller is on 0.8.
- **A coverage-guided fuzzer (`cargo-fuzz`).** Finds deeper faults, but needs a nightly toolchain and runs until stopped, so it fits no time-limited group. Rejected for now.
