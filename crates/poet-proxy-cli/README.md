# poet-proxy-cli

Build with `cargo build -p poet-proxy-cli`. Run `poet-proxy --help` for syntax and `poet-proxy schema` for the network policy format. Pass `--allow HOST` (repeatable) for a zero-config allowlist, or `--policy FILE` for a TOML policy with secret bindings. See the [main README](../../README.md) for quick start and usage.

The listener binds IPv4 loopback and issues a new proxy credential for each run. Programs must honor the proxy settings. Restrict other routes separately if the program is untrusted. Windows verification remains open.
