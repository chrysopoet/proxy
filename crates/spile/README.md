# spile

The core: the network rules of a confined program ([ADR d4ka](../../docs/adr/2026-12-09-124412-d4ka-spile-the-egress-relay-as-its-own-product.md)). Pure, with no system, and depends on nothing.

## Interface

| Item | Is |
|---|---|
| `Host` | A host name: letters, digits, `-` and `.`, compared without case. `new`, `from_header` (a `Host` header, with its port) |
| `HostRule` | A host entry: `Name` (that host), `Suffix` (`*.name`: every host under it, not the name itself) or `Any` (`*`). `new`, `matches`, `text` |
| `is_public(address)` | Whether an address may be reached: not loopback, private, link-local, unique local, shared, documentation, benchmark, multicast, unspecified or broadcast. An IPv4 address inside an IPv6 one is judged as itself |
| `Secret`, `SecretBinding` | A secret's name and value (its `Debug` hides the value), and the hosts it may be sent to |
| `placeholder(prefix, name)` | What a program holds in place of a secret: the caller's prefix, then the name |
| `NetworkSection` | A policy's network section without the secrets' values: `new(hosts, bindings)` (names checked, every bound host a name entry), `hosts`, `bindings`, `into_rules(secrets)`. Its TOML form is [`spile-toml`](../spile-toml/README.md)'s |
| `Rules` | `new(hosts, bindings, secrets)`: every bound secret given, every bound host a name entry |
| `Rules::allowing`, `decide`, `tunnel`, `tunnel_decision` | Which entry allows a host (a name before a pattern before `*`); the decision on a request; the verdict on a tunnel (allowed host, port 443, no secret bound) |
| `Rules::denied_body`, `hosts_line`, `refused_hosts` | The refusal `{"code":"egress_denied","host",…,"policy_line"}`, with the policy's `hosts` line that would allow the host; the hosts a line could allow |
| `Rules::private_body`, `port_refused_body`, `inspection_body` | The bodies of the other refusals |
| `Rules::substitute(prefix, host, head)` | The head with each placeholder of a secret bound to `host` replaced, in `Authorization` only, and how many |
| `Decision` | Host, port, path without its query, allowed, the entry that allowed it, the address reached, substitutions. No header and no value |
| `Tunnel`, `TUNNEL_PORT`, `PLAIN_PORT` | `Open`, `NotAllowed`, `PortRefused`, `NeedsInspection`; 443 and 80 |
| `Error` | `BadHost`, `BadSecretName`, `SecretEmpty`, `BindingOutsideHosts`, `SecretMissing` |

The example is the Rust example in the [main README](../../README.md).

## Tests

Unit tests of every rule, moved with the code. `tests/generated.rs` checks 20,000 generated host names and entries: none panics, each accepted one reads back as itself, and a name entry matches its host.
