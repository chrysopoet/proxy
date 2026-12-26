# Local egress comparison

Run from the Spile checkout on macOS with Python 3, Cargo, Ledgerbook, Squid 7.8 and mitmdump 12.3.2 on PATH. Use a disposable TMPDIR. For an extracted Homebrew Squid bottle set SPILE_SQUID_LIB to its disposable OpenSSL library directory.

Each run starts a fresh local HTTP origin and proxy. The client sends a direct HEAD, an allowed HEAD through the proxy and a denied HEAD naming localhost. All requests stay local. The test-only Spile resolver maps port 80 to the disposable origin port. The other proxies address the ephemeral port directly. The driver uses HTTP for a synthetic credential and never reads a real token.

```sh
cargo build --offline --locked -p spile-testkit --example comparison
python3 -B measurements/comparison/trial.py controls spile
python3 -B measurements/comparison/trial.py controls squid
python3 -B measurements/comparison/trial.py controls mitmdump
ledgerbook spec check measurements/comparison/spec.toml
ledgerbook spec run measurements/comparison/spec.toml
```

Controls require a 204 answer with the right dummy value and a 403 with no origin request. They check a false refusal and leaked token against the grader. Ledgerbook records the elapsed microseconds for the first allowed proxy request minus the preceding direct request, excluding startup. Three interleaved runs describe this local fixture only. No TLS, network delay, steady state or significance claim is implied.

Spile receives the value in its fixture process and the simulated client supplies a placeholder. The two general proxies use host rules without credential injection extensions, so the simulated client supplies the dummy value. Client visibility is a property of that configuration. It does not measure compromise, prove secrecy of every log or characterize custom extensions.
