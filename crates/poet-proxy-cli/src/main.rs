//! Run a cooperating program through `poet-proxy`.
use std::env;
use std::ffi::OsString;
use std::fs;
use std::process::{Command, ExitCode, Stdio};

use poet_proxy::{placeholder, HostRule, Rules, Secret};
use poet_proxy_relay::Relays;

const PREFIX: &str = "POET_PROXY_PLACEHOLDER_";
const HELP: &str =
    "poet-proxy run --allow HOST [--allow HOST...] [--port N] [--json] -- PROGRAM [ARGS...]
poet-proxy run --policy FILE [--port N] [--json] -- PROGRAM [ARGS...]
poet-proxy schema
poet-proxy --help

Pass --allow HOST (repeatable) for a zero-config allowlist, or --policy FILE
for a TOML network section with optional secret bindings (set each named
secret in the environment). The child must honor authenticated HTTP proxy
settings. This is not a sandbox. Port 0 (default) selects a free loopback
port. With --json child stdout is redirected to stderr and stdout holds one
result. Exit codes: child status, 2 for usage or policy, 1 for relay or
launch failure.";

type Failure = (u8, &'static str);
const USAGE: Failure = (2, "invalid arguments, see poet-proxy --help");
const POLICY: Failure = (2, "invalid policy or missing secret");
const RELAY: Failure = (1, "cannot start proxy");

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let json = args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--json");
    match execute(&args, json) {
        Ok(code) => code.into(),
        Err((code, message)) => {
            if json {
                println!(r#"{{"exit":{code},"error":"{message}","decisions":[]}}"#);
            } else {
                eprintln!("poet-proxy: {message}");
            }
            code.into()
        }
    }
}

fn execute(args: &[OsString], json: bool) -> Result<u8, Failure> {
    match args {
        [cmd] if cmd == "--help" || cmd == "help" || cmd == "-h" => {
            println!("{HELP}");
            return Ok(0);
        }
        [cmd] if cmd == "schema" => {
            println!(
                r#"{{"input":{},"output":{{"exit":"integer","decisions":"array","error":"optional string"}}}}"#,
                poet_proxy_toml::schema()
            );
            return Ok(0);
        }
        [cmd, ..] if cmd == "run" => {}
        _ => return Err(USAGE),
    }
    let split = args.iter().position(|a| a == "--").ok_or(USAGE)?;
    let mut flags = args[1..split].iter();
    let mut file = None;
    let mut allow = Vec::new();
    let mut port = None;
    let mut seen_json = false;
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--policy") if file.is_none() => file = Some(flags.next().ok_or(USAGE)?),
            Some("--allow") => allow.push(flags.next().ok_or(USAGE)?),
            Some("--port") if port.is_none() => {
                port = Some(
                    flags
                        .next()
                        .and_then(|n| n.to_str()?.parse().ok())
                        .ok_or(USAGE)?,
                );
            }
            Some("--json") if !seen_json => seen_json = true,
            _ => return Err(USAGE),
        }
    }
    if file.is_some() == !allow.is_empty() {
        return Err(USAGE);
    }
    let (program, argv) = args[split + 1..].split_first().ok_or(USAGE)?;
    let mut child = Command::new(program);
    child.args(argv);
    let rules = if let Some(path) = file {
        let text = fs::read_to_string(path).map_err(|_| POLICY)?;
        let section = poet_proxy_toml::parse(&text).map_err(|_| POLICY)?;
        let mut secrets = Vec::new();
        for binding in section.bindings() {
            let name = &binding.name;
            let value = env::var(name).map_err(|_| POLICY)?;
            if value.contains(['\r', '\n']) {
                return Err(POLICY);
            }
            secrets.push(Secret::new(name, value).map_err(|_| POLICY)?);
            child.env(name, placeholder(PREFIX, name));
        }
        section.into_rules(secrets).map_err(|_| POLICY)?
    } else {
        let hosts = allow
            .into_iter()
            .map(|value| {
                let text = value.to_str().ok_or(POLICY)?;
                HostRule::new(text).map_err(|_| POLICY)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Rules::new(hosts, vec![], vec![]).map_err(|_| POLICY)?
    };
    let relay = Relays::new(env::temp_dir(), PREFIX)
        .loopback(&rules, port.unwrap_or_default())
        .map_err(|_| RELAY)?;
    for key in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        child.env(key, relay.proxy_url());
    }
    child.env("no_proxy", "").env("NO_PROXY", "");
    let mut anchor = None;
    if let Some(pem) = relay.trust_anchor() {
        let file = tempfile::NamedTempFile::new().map_err(|_| RELAY)?;
        fs::write(file.path(), pem).map_err(|_| RELAY)?;
        for key in [
            "POET_PROXY_CA",
            "NODE_EXTRA_CA_CERTS",
            "GIT_SSL_CAINFO",
            "CURL_CA_BUNDLE",
            "SSL_CERT_FILE",
        ] {
            child.env(key, file.path());
        }
        anchor = Some(file);
    }
    if json {
        child.stdout(Stdio::from(std::io::stderr()));
    }
    let status = child.status().map_err(|_| (1, "cannot run program"))?;
    drop(anchor);
    let exit = status.code().unwrap_or(1) as u8;
    let decisions = relay.close();
    if json {
        println!("{}", poet_proxy_toml::report(exit, &decisions));
    } else {
        for d in decisions {
            let action = if d.allowed { "allow" } else { "deny" };
            eprintln!(
                "{action} {}:{} substitutions={}",
                d.host, d.port, d.substitutions
            );
        }
    }
    Ok(exit)
}
