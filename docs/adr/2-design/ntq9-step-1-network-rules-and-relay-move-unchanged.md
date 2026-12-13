+++
id = "ntq9"
title = "Step 1: network rules and relay move unchanged"
date = 2026-12-09
needs = ["d4ka"]
amends = []
supersedes = []
+++
# ADR ntq9: Step 1: network rules and relay move unchanged

Approved by the owner on 2026-12-09, as ADR 0002 under the earlier numbering. Its approval is recorded again in the new layout by the owner's command.

## Context

[ADR d4ka](../1-product/d4ka-spile-the-egress-relay-as-its-own-product.md) makes the move its first step. Another product's relay moves here unchanged, with its tests. That product then switches to spile and deletes its copy, in one change across both repositories.

What moves, read from that product's code on 2026-12-09:

- **The network rules,** in that product's core, pure and with no system:
  - a host name, checked and compared without case;
  - a host entry: a name, a suffix pattern `*.name`, or `*`;
  - the check that an address is public;
  - a secret, whose `Debug` hides its value, and a secret bound to hosts;
  - the rules themselves: which entry allows a host, the decision on a request, the verdict on a tunnel;
  - the refusal bodies, and the policy line that would allow a host;
  - the replacement of a placeholder in the `Authorization` header.
- **The relay,** an adapter on Unix, about 1,000 lines:
  - a Unix socket in a folder of its own;
  - plain HTTP, absolute-form requests, `CONNECT` tunnels, and `https://` URLs;
  - HTTPS inspection with a certificate authority for each run;
  - private addresses refused;
  - the decisions recorded in order.

  It uses `rustls` on `aws-lc-rs` (key exchange X25519MLKEM768 first), `rcgen`, `webpki-roots`, `time` and `tempfile`.
- **Its tests:** the rules' unit tests (about 400 lines), and the relay's tests against stand-in servers: requests, refusals, hosts, inspection, and the negotiated key exchange.

The same code also carries links to a granted host port and host socket. The owner decided on 2026-12-09 that they stay with that product. A sandbox decides those crossings, and a program on the host has no use for them (ADR 0001's open question).

## Decision

The owner chose three points on 2026-12-09:
- the network rules are spile's core, which the other product takes and uses as its own types;
- the port and socket links stay with that product;
- the caller gives the placeholder's prefix.

### What the core holds (`spile`)

- **The network rules, unchanged:**

  | Item | Is |
  |---|---|
  | `Host` | A host name, with `new` and `from_header` |
  | `HostRule` | `Name`, `Suffix` or `Any`, with `new`, `matches` and `text` |
  | `is_public` | Whether an address may be reached |
  | `Secret`, `SecretBinding` | A secret's name and value, and the hosts it may be sent to |
  | `Decision` | What one request decided |
  | `Rules` | `new`, `hosts`, `bindings`, `allowing`, `decide`, `tunnel`, `tunnel_decision`, `denied_body`, `hosts_line`, `refused_hosts`, `substitute`, and the bodies of the other refusals |
  | `Tunnel`, `TUNNEL_PORT`, `PLAIN_PORT` | The verdict on a tunnel, and the two ports |

- **The placeholder's prefix is the caller's.**
  - A placeholder is the prefix, then the secret's name, written by `placeholder(prefix, name)`.
  - `Rules::substitute` takes the prefix.
  - spile names no caller. Its own form is decided with its command, at step 3.
- **Errors, each with a constant identity:**

  | Error | When |
  |---|---|
  | `BadHost` | A host name or entry that is not valid |
  | `BadSecretName` | A secret's name that is not letters, digits and `_` |
  | `SecretEmpty` | A secret with no value |
  | `BindingOutsideHosts` | A secret bound to a host that no name entry allows |
  | `SecretMissing` | A bound secret with no value given |

  A caller maps them to codes of its own.
- **It depends on nothing,** and builds on every system.

### What the adapter holds (`spile-relay`)

- **The relay, unchanged,** behind an interface of spile's own:
  - `Relays::new(folder, placeholder_prefix)`, with `resolve_with`, `check_upstreams_with` (PEM roots), and `resolve_locally_with` for tests;
  - `open(&Rules)` gives a `Relay`, or the system's error when it cannot listen;
  - a `Relay` has `address`, `decisions`, `trust_anchor` and `close`, which gives the decisions back. Dropping it closes it.
- **`resolve_locally_with` exists only with the `test-stand-ins` feature,** which no product enables, as today.
- **Unix only.** On Windows the crate is empty, as today.
- **The same dependencies, versions and features** as the code that moves, so the product that switches keeps one version of each.

### Around them

- **`spile-consumer`:** no code. Its tests use the library crates alone:
  - they build rules and read a decision;
  - they open a relay, send a request for a host that is not allowed, and read the refusal and its decision.
- **`spile-testkit` is not made in this step.** The moved tests keep their stand-in servers. The testkit, with a fake upstream that fails on demand and the relay's contract, is made with the command at step 3, when there is a second listener to hold to it.
- **Every library crate** has `#![warn(missing_docs)]` and a README.
- **The core's documentation** starts with what spile is for. Its golden path is a doc test: rules that refuse a host, and the policy line that would allow it. The main README shows the same code, and a test keeps the two equal.
- **A dependency test** in the consumer crate:
  - the core depends on nothing;
  - the relay depends on the core only;
  - the consumer has no normal dependencies;
  - only the relay takes the TLS crates.

### How it is checked

- **The move is shown first in the other product.** Its relay tests are run unchanged against spile through its adapter. Then they move here, with only their imports and the relay's constructor changed.
- **Unit:** the rules' tests, moved.
- **Integration:** the relay's tests against stand-in servers, moved, including the negotiated X25519MLKEM768.
- **Consumer:** the library crates alone.
- **Security:**
  - the moved tests show that a secret never reaches a host it is not bound to, that a host not allowed is never connected to, and that a private address is refused;
  - a new test shows that no decision holds a secret value or a header value.
- **Fuzz:** the request parser and the network section's parser are fuzzed at step 2, when the section's parser comes here. This step adds generated tests that need no new dependency:
  - random host names and entries are checked without a panic, and every entry that is accepted reads back as its text;
  - random request heads get an answer or a refusal from the relay's parser without a panic.
- **The groups:** every test needs only the machine, so all are in CI and in the local 5-minute group.
- **The other systems:** `crosscheck` before the push.

## Consequences

**Positive**
- The relay and the rules it enforces have one home, and the other product keeps no copy.
- One host matcher from the start: step 2 moves only the network section's parser.

**Negative**
- The other product's core takes spile's core as a dependency, so a change to a rule type is a change in both.
- No testkit until step 3.

## Alternatives considered

- **Copy the rules into spile, and let the other product keep its own.** A smaller change there, but two host matchers until step 2. Rejected by the owner.
- **Move the port and socket links too.** Another sandbox could take them from spile, but spile would carry a sandbox's crossing that has no use alone. Rejected by the owner.
- **A fixed placeholder form of spile's.** Simpler, but the other product's guests would see a new form. Rejected by the owner.
