# spile-relay

On Unix, `Relay::available` checks the worker and the socket device and inode
at the original private path. Treat a false answer as a lost relay. A true
answer only describes that instant. Keep the directory private and check
again before accepting work. Shutdown uses a private socket pair so removing
or replacing the endpoint cannot prevent the listener from waking. Requests
already accepted can still take time to drain.

For Git HTTPS, give Git a placeholder as the entire Basic password. Spile decodes the header and replaces only an exact password for a bound host. A Bearer placeholder in a host-scoped `http.extraHeader` also works when the provider accepts Bearer. Use TLS and keep real tokens out of URLs and configuration.

The local `git_headers` fixture uses disposable credentials and a synthetic Git origin. [GitHub](https://docs.github.com/en/get-started/git-basics/about-remote-repositories) and [GitLab](https://docs.gitlab.com/user/profile/personal_access_tokens/) document tokens as passwords. [Azure Pipelines](https://learn.microsoft.com/azure/devops/pipelines/repos/azure-repos-git) documents a Bearer header for its job token. No live provider login was tested.

`Relays::via_proxy` requires an HTTP CONNECT proxy for all upstream connections. Supply a trusted proxy address and optional Basic credentials as a `Secret` containing `user:password`. Use a protected link to the proxy because CONNECT authentication is plaintext. The proxy must accept numeric targets. Origin TLS still verifies the original host. The audit receiver correlates starts and outcomes by tunnel number and, for composed reads, operation ID. A failed tunnel has no direct fallback.

For versioned policy, consume a lookup with `scope(revision)`. Request a fresh `hop` with the current revision, host and port for every explicit redirect or retry. No redirect is automatic. Call `revoke` before replacing a policy. It invalidates outstanding hops and waits for a credential write already in progress. A new revision needs a new scope.

`Grant::inspect` supplies only the approved host and path to an optional inspector. Return `Ok(false)` to deny or an error to signal unavailability. Both prevent dispatch. The returned `Inspection` code omits the inspector's error text. A pass still requires the original grant at dispatch.

Use `Lookup::pin` to bind a credentialed HEAD operation to an exact path and SHA-256 digest of a trusted program. The supervising host must identify the actual client and supply its executable file handle. The grant checks that handle and the current file at the pinned path. This library API cannot authenticate an arbitrary proxy peer. Never accept a client-supplied identity as evidence.

Use one `operation::Journal` writer per run for replayable reads. Pass a durable append callback to `once` and restore the complete event list with `resume`. An interrupted attempt returns `Indeterminate` on replay. Keep the scope and operation numbers unique and stable across restarts.

For a composed metadata read, the trusted host calls `Relays::lookup` with an exact host and binding. Call `head` once with a scoped ID, host and path. Only an HTTPS status or a bounded failure is returned. Redirects are terminal. The testkit's `composed_lookup` fixture exercises this without an orchestration runtime.

Both listeners expose `subscribe()` for future decisions in record order. Each receiver has its own unbounded queue. Drain it continuously or drop it when finished. Use `decisions()` for a snapshot and `close()` for the final record.

The relay carries requests under the rules of [`spile`](../spile/README.md). See [ADR d4ka](../../docs/adr/2026-12-09-124412-d4ka-spile-the-egress-relay-as-its-own-product.md). Use `Relays::loopback(&rules, 0)` and pass its sensitive `proxy_url()` to the client for authenticated HTTP proxy access. On Unix callers can also open a private socket.

## Interface

| Item | Is |
|---|---|
| `Relays::new(folder, placeholder_prefix)` | Opens relays, each on a Unix socket in a folder of its own under `folder`, replacing placeholders written with the prefix |
| `.resolve_with(f)` | Looks names up with `f`, still refusing an address that is not public |
| `.check_upstreams_with(pem)` | Checks HTTPS hosts against these roots instead of the Mozilla roots |
| `.resolve_locally_with(f)` | Does not check the address, for a stand-in in a test. Only with the `test-stand-ins` feature, which no product enables |
| `open(&Rules)` | A `Relay`, or the system's error when it cannot listen |
| `Relay::address`, `decisions`, `trust_anchor`, `close` | Its socket; the decisions so far; the run's authority in PEM when a host is inspected; stop, wait for the requests in progress, and give every decision. Dropping it closes it |

## What it does

| The request | The relay |
|---|---|
| for a host the rules allow, plain HTTP | replaces a bound secret's placeholder in `Authorization`, forwards to port 80 with `Connection: close`, and sends the answer back. Another port is `403` |
| for a host not allowed | `403` with `egress_denied` and the policy line, and does not connect |
| not HTTP/1.x, or no single `Host` | `400`, and no decision |
| a name that resolves to a private address | `403` with `"policy_line":null`, and does not connect |
| an allowed host that cannot be reached | `502` with `upstream_unreachable` |
| `CONNECT host:443`, allowed, no secret bound | a tunnel: bytes copied both ways, unread |
| `CONNECT` to another port, or not allowed | `403` |
| `CONNECT host:443` with a secret bound | inspected: TLS with the program under the run's authority (ECDSA P-256, in memory, a day), the server name checked, one request read, the placeholder replaced, sent on over TLS with the host's certificate checked |
| `GET https://host/path` | sent over TLS on 443, the placeholder replaced for a bound host |
| an HTTPS host whose certificate does not check | `502` with `upstream_certificate`, and nothing sent |
| an HTTPS body not given by `Content-Length` | `411` with `length_required` |

TLS offers the post-quantum hybrid X25519MLKEM768 first, on both sides.

## Limits

- One request for each connection. A connection idle for 30 seconds ends.
- A head over 64 KiB is `400`. A body is forwarded as it comes.
- A tunnel to a host with no secret is not read: the decision records the connection, not its requests.
- The socket path must be under 100 bytes (macOS allows 104).

## Tests

`tests/relay.rs`, `tests/hosts.rs` and `tests/inspect.rs` check requests, substitution, refusals, private addresses, tunnels and inspection against stand-ins on this machine, including the negotiated X25519MLKEM768, and that no decision holds a secret or a header value. `tests/generated.rs` sends 500 generated heads: each gets `400` or `403`, and no host is looked up.
