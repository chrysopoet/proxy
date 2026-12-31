# poet-proxy-testkit

Run `cargo test -p poet-proxy-testkit` from the workspace. The listener contract uses authenticated IPv4 loopback on every target and a private Unix socket where available. It checks refusal, successful forwarding, live decisions and removal of proxy authentication headers. Failure fixtures cover stalled, refused and untrusted upstreams.

The operation tests use a private TLS origin and synthetic credentials. The Git fixture requires Git on PATH. The comparison example uses a test-only resolver and must stay outside production builds. See the [experiment instructions](../../measurements/comparison/README.md).
