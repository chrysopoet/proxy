# spile-cli

Build with `cargo build -p spile-cli`. Run `spile --help` for syntax and `spile schema` for the network policy format. See the [command guide](../../README.md#run-a-program) for environment variables, output and exit codes.

The listener binds IPv4 loopback and issues a new proxy credential for each run. Programs must honor the proxy settings. Restrict other routes separately if the program is untrusted. Windows verification remains open.
