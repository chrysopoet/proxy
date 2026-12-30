+++
id = "chrysopoet/spile/d4ka"
area = "product"

[[claim]]
id = "c1"
text = "Unix and loopback clients can subscribe to allowed and denied decisions before closing the relay, in snapshot order."
check = "test crates/spile-testkit/tests/listeners.rs::listener_contract"

[[claim]]
id = "c2"
text = "A local Git client sends a Basic password or a Bearer placeholder through the relay and only the bound origin receives the value."
check = "test crates/spile-testkit/tests/git.rs::git_headers"
+++
# spile: the egress relay as its own product

## Context

An **egress relay** is the one way a confined program reaches the network. It allows the hosts a policy grants and refuses the rest, puts a secret into a request where the program holds only a placeholder, inspects HTTPS for the hosts a secret is bound to, and records each crossing. A program that holds a placeholder can leak nothing of value, and the record shows what left the machine.

A sandbox product held such a relay as one of its crates: its VM sandbox reaches the relay over a Unix socket, and its native sandbox over a port. A relay that is a crate inside one sandbox product costs this:

- **A program that is not in that sandbox cannot use it.** An agent run on the host, or in another sandbox, gets no placeholders and no record.
- **The relay's stage is the sandbox's.** It is small and complete, and would wait for a whole sandbox's publish criteria.
- **One decision has two homes.** The sandbox matches hosts in its policy, and the relay matches them again.

### The field

Read on 2026-12-09 from each project's documentation, not run here.

| Alternative | Does well | Falls short for this use |
|---|---|---|
| nono | A domain filter and credential injection for an agent | Inside its own sandbox; not offered as a component |
| Anthropic's sandbox-runtime | A domain proxy for a sandboxed command | Inside its sandbox; no placeholders |
| Docker Sandboxes | A proxy on the host that injects credentials | Needs Docker; inside its product |
| Brig | A credential broker for agents | Credentials only; no host policy or record of crossings |
| NVIDIA OpenShell | Placeholders replaced by its supervisor | Inside its own runtime |
| microsandbox | Placeholders, with DNS, SNI and `Host` checked | Inside its sandbox |
| A general proxy (Squid, mitmproxy) | Mature filtering and TLS inspection | No placeholders bound to hosts; a refusal does not say what to allow; a program of its own, not a library |

**The gap:** each agent sandbox ships its own relay inside it. None offers deny-by-default hosts, placeholders bound to hosts, HTTPS inspection only where a secret needs it, a refusal that names the policy line, and a record that never holds a secret, as a component another sandbox or a program on the host can take.

**Not verified:** whether any of these offers its relay as a library or a separate program (as far as was read, none does); how each handles a name that resolves to a private address. No comparison has been run.

## Current State

**Stage:** incubating.

### What it is

- **spile is the network crossing of a confined program.** It decides which hosts the program may reach, from a policy's network section, and is the only place that decides it. A caller passes the section to spile unchanged and keeps no host matcher of its own.
- **It owns** the format of the network section, the matching of hosts and patterns, placeholders and their replacement, HTTPS inspection with a certificate authority for each run, and the record of crossings.
- **A refusal names the policy line that would allow it,** as a stable code and the line, so a caller can show it in one line.
- **The record holds placeholders, never secret values,** and never a header value or a byte of a tunnel.
- **It keeps no secret and no data on disk.** A caller gives it the secrets' values for the run, in memory; where they are kept is the caller's.
- **It depends on no other product.**
- **Alone, it guards a cooperating program; with a sandbox, it confines one.** A program on the host that ignores the proxy settings can reach the network around spile; only a sandbox that allows no other way out enforces it. Placeholders protect the secrets either way.

### Interface

- **The library comes first.** `start` a relay with a network section, the secrets' values and a listener (a Unix socket or a port on the loopback address); `close` it and get the record back. A caller can also stream the record while the relay runs.
- **One command:** `spile run --policy FILE [--port N] [--json] -- PROGRAM [ARGS...]` starts a relay, runs the program with the proxy settings and the placeholders in its environment, and prints the record when it ends. Each secret's value comes from an environment variable that the policy names, never from a flag. It follows the project's command-line rules, including `--json` and `schema`.

### Crates

Named under organisation ADR kftc, each created when its piece starts.

| Crate | Is |
|---|---|
| `spile` | The core: the network section, host matching, placeholders, the decision, the record, the errors. Depends on nothing |
| `spile-toml` | The adapter of the network section's format: its TOML parser and its schema (ADR 8w8w) |
| `spile-relay` | The adapter on the machine: the listener, HTTP, `CONNECT`, the run's certificate authority and TLS on `aws-lc-rs`, as organisation ADR gmyg requires |
| `spile-testkit` | A fake upstream that fails on demand (refuses, hangs, returns a bad certificate), and the contract of the relay |
| `spile-cli` | The command, an adapter that holds no logic another caller would need |
| `spile-consumer` | No code: tests that use only the library crates, as another product would |

### What each crate holds

The owner chose three points: the network rules are spile's core, which that sandbox product takes and uses as its own types; the links to a granted host port and host socket stay with the sandbox product, because a sandbox decides those crossings and a program on the host has no use for them; and the caller gives the placeholder's prefix.

- **The core `spile` holds the network rules:** `Host` and `HostRule` (a name, a `*.name` suffix, or `*`), `is_public`, `Secret` and `SecretBinding`, `NetworkSection` (the hosts and the bindings, without values), `Decision`, `Rules` (which entry allows a host, the decision on a request, the verdict on a tunnel, the refusal bodies, the policy line that would allow a host, the replacement of a placeholder in the `Authorization` header), and `Tunnel` with the two ports. It depends on nothing and builds on every system.
- **The placeholder's prefix is the caller's.** A placeholder is the prefix, then the secret's name, written by `placeholder(prefix, name)`; `Rules::substitute` takes the prefix. spile names no caller.
- **Errors have constant identities:** `BadHost`, `BadSecretName`, `SecretEmpty`, `BindingOutsideHosts` and `SecretMissing`. A caller maps them to codes of its own.
- **The relay adapter** provides `Relays::loopback` on all targets and `Relays::open` on Unix. The loopback listener binds IPv4 localhost and requires a fresh proxy password on each run. Both listeners expose `subscribe`, `decisions`, `trust_anchor` and `close`. The test-only resolver is behind the `test-stand-ins` feature.
- **The consumer crate** exercises the public libraries alone. `spile-testkit` checks the shared listener contract and hosts disposable upstream fixtures.
- **Every library crate** has `#![warn(missing_docs)]` and a README. The core's documentation starts with what spile is for, and its golden path is a doc test, shown the same in the main README and kept equal by a test.
- **The adapter `spile-toml` reads the network section** from TOML into the core's `NetworkSection`, as ADR 8w8w decides.
- **A dependency test** in the consumer crate: the core depends on nothing, the relay and `spile-toml` on the core only, the consumer has no normal dependencies, only the relay takes the TLS crates, and only `spile-toml` takes `toml` and `serde`.
- **Tests.** Security tests show that a secret never reaches a host it is not bound to, that a host not allowed is never connected to, that a private address is refused, and that no decision holds a secret value or a header value. Generated tests check host names and entries, and request heads, without a panic.

### The advantage claimed, and how it is judged

- **The claim to test:** the one relay that another sandbox, or a program on the host, can take as a component, with placeholders bound to hosts, a refusal that names the line to add, and a record with no secret in it.
- **The comparison,** recorded with the project's measurement tool, runs the same task through spile and through each alternative that can run alone, and records the refusals, what each leaks of a secret, and the time a request adds. A claim that does not hold is dropped, not softened.

### How the repositories work together

Another product depends on spile through a path dependency while they are developed side by side, and through a git tag once it is stable.

### Supported systems and tests

- **macOS, Linux and Windows.** The authenticated loopback listener has been exercised on macOS. Verify the common listener contract on Windows before closing the Windows plan item.
- **No inference engine is involved,** so the runtimes do not apply.
- **Tests:** the core's decisions with fakes; the relay's contract against the fake upstream; fuzz tests of the request parser and of the network section, as both are untrusted input; security tests that a secret never appears in the record, in a refusal or in a log, that a host not allowed is never connected to, and that a name resolving to a private address is refused. Every test needs only the machine, so all are in CI and in the local 5-minute group.

### Criteria

- **Publish:**
  - It meets organisation 0006-compatibility.md.
  - Its API has not changed while the chrysopoet products were its only users.
  - The repository is checked for secrets and internal paths.
  - The claimed advantage is shown by the comparison above, or is not claimed.
  - The name is checked again on crates.io and on GitHub. On 2026-12-09 it was free on both, and as a Homebrew formula and cask.

## Consequences

**Positive**
- Any confined program, in that sandbox or not, can reach the network through one relay with placeholders and a record.
- Network access is decided in one place, and the relay and the rules it enforces have one home.
- The relay has its own stage and can be public before the sandbox.

**Negative**
- One more repository to keep.
- A caller's core takes spile's core as a dependency, so a change to a rule type is a change in both.
- Alone, on the host, spile does not stop a program that ignores the proxy; that has to be said wherever it is offered.
- The network section's format is spile's, so a change to it is a change in every caller's policy.

## Alternatives considered

- **Keep it in the sandbox product.** No new repository, but no program outside that sandbox can use it, and the host matching stays in two places. Rejected.
- **Adopt a general proxy (Squid, mitmproxy).** Mature, but no placeholders bound to hosts and no refusal that names a line; each would be built on top, in another language. Rejected.
- **spile keeps the secrets in the system's keychain.** It would own data on the machine and a keychain adapter for each system, which the caller already has. Rejected: the caller gives the values.
- **Copy the rules into spile, and let the sandbox product keep its own.** A smaller change there, but two host matchers. Rejected.
- **Move the port and socket links too.** Another sandbox could take them from spile, but spile would carry a sandbox's crossing that has no use alone. Rejected.
- **A fixed placeholder form of spile's.** Simpler, but the sandbox product's guests would see a new form. Rejected.
- **A library alone, with no command.** A person who runs an agent on the host needs to start it, so it ships one. Rejected.
