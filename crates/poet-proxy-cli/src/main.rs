//! Run a cooperating program through `poet-proxy`.
use std::env;
use std::ffi::OsString;
use std::fs;
use std::process::{Command, ExitCode, Stdio};

use poet_proxy::{placeholder, Decision, HostRule, Rules, Secret};
use poet_proxy_relay::Relays;

const PREFIX: &str = "POET_PROXY_PLACEHOLDER_";
const VERSION: &str = concat!("poet-proxy ", env!("CARGO_PKG_VERSION"));
const HELP: &str =
    "poet-proxy run --allow HOST [--allow HOST...] [--port N] [--json] -- PROGRAM [ARGS...]
poet-proxy run --policy FILE [--port N] [--json] -- PROGRAM [ARGS...]
poet-proxy schema
poet-proxy --version
poet-proxy --help

Pass --allow HOST (repeatable) for a zero-config allowlist, or --policy FILE
for a TOML network section with optional secret bindings (set each named
secret in the environment). The child must honor authenticated HTTP proxy
settings. This is not a sandbox. Port 0 (default) selects a free loopback
port. With --json child stdout is redirected to stderr and stdout holds one
result. Exit codes: child status, 2 for usage or policy, 1 for relay or
launch failure.";

struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn usage() -> Self {
        Self::new(2, "invalid arguments, see poet-proxy --help")
    }
}

enum Action<'a> {
    Help,
    Version,
    Schema,
    Run(RunOptions<'a>),
}

struct RunOptions<'a> {
    policy: Option<&'a OsString>,
    allow: Vec<&'a OsString>,
    port: u16,
    json: bool,
    program: &'a OsString,
    argv: &'a [OsString],
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match parse_args(&args) {
        Ok(Action::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Action::Version) => {
            println!("{VERSION}");
            ExitCode::SUCCESS
        }
        Ok(Action::Schema) => {
            println!(
                r#"{{"input":{},"output":{{"exit":"integer","decisions":"array","error":"optional string"}}}}"#,
                poet_proxy_toml::schema()
            );
            ExitCode::SUCCESS
        }
        Ok(Action::Run(options)) => {
            let json = options.json;
            match run(options) {
                Ok(code) => code.into(),
                Err(failure) => report_failure(json, failure),
            }
        }
        Err((json, failure)) => report_failure(json, failure),
    }
}

/// Format a command result as JSON without request paths, headers, or secret values.
fn report(exit: u8, decisions: &[Decision]) -> serde_json::Value {
    let rows: Vec<_> = decisions
        .iter()
        .map(|d| {
            serde_json::json!({
                "host": d.host, "port": d.port, "allowed": d.allowed,
                "allowed_by": d.allowed_by, "address": d.address, "substitutions": d.substitutions
            })
        })
        .collect();
    serde_json::json!({"exit": exit, "decisions": rows})
}

/// Format a command failure as JSON without secret values.
fn report_error(exit: u8, error: &str) -> serde_json::Value {
    serde_json::json!({"exit": exit, "error": error, "decisions": []})
}

fn report_failure(json: bool, failure: Failure) -> ExitCode {
    if json {
        println!("{}", report_error(failure.code, &failure.message));
    } else {
        eprintln!("poet-proxy: {}", failure.message);
    }
    failure.code.into()
}

fn parse_args(args: &[OsString]) -> Result<Action<'_>, (bool, Failure)> {
    match args {
        [cmd] if cmd == "--help" || cmd == "help" || cmd == "-h" => Ok(Action::Help),
        [cmd] if cmd == "--version" || cmd == "-V" => Ok(Action::Version),
        [cmd] if cmd == "schema" => Ok(Action::Schema),
        [cmd, sub] if cmd == "help" && sub == "run" => Ok(Action::Help),
        [cmd, rest @ ..] if cmd == "run" => parse_run(rest),
        _ => Err((false, Failure::usage())),
    }
}

fn parse_run(rest: &[OsString]) -> Result<Action<'_>, (bool, Failure)> {
    let mut policy: Option<&OsString> = None;
    let mut allow: Vec<&OsString> = Vec::new();
    let mut port: Option<u16> = None;
    let mut json = false;
    let mut invalid = false;
    let mut command: Option<(&OsString, &[OsString])> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].to_str() {
            Some("--") => {
                if let Some((program, argv)) = rest[i + 1..].split_first() {
                    command = Some((program, argv));
                } else {
                    invalid = true;
                }
                break;
            }
            Some("--help" | "-h") => return Ok(Action::Help),
            Some("--policy") => {
                i += 1;
                match rest.get(i) {
                    Some(value) if policy.is_none() => policy = Some(value),
                    _ => invalid = true,
                }
            }
            Some("--allow") => {
                i += 1;
                match rest.get(i) {
                    Some(value) => allow.push(value),
                    None => invalid = true,
                }
            }
            Some("--port") => {
                i += 1;
                match rest.get(i).and_then(|n| n.to_str()?.parse().ok()) {
                    Some(parsed) if port.is_none() => port = Some(parsed),
                    _ => invalid = true,
                }
            }
            Some("--json") => {
                if json {
                    invalid = true;
                }
                json = true;
            }
            _ => invalid = true,
        }
        i += 1;
    }
    if invalid || policy.is_some() == !allow.is_empty() {
        return Err((json, Failure::usage()));
    }
    let Some((program, argv)) = command else {
        return Err((json, Failure::usage()));
    };
    Ok(Action::Run(RunOptions {
        policy,
        allow,
        port: port.unwrap_or_default(),
        json,
        program,
        argv,
    }))
}

fn run(options: RunOptions<'_>) -> Result<u8, Failure> {
    let mut child = Command::new(options.program);
    child.args(options.argv);
    let rules = if let Some(path) = options.policy {
        let text =
            fs::read_to_string(path).map_err(|_| Failure::new(2, "cannot read policy file"))?;
        let section = poet_proxy_toml::parse_detailed(&text)
            .map_err(|error| Failure::new(2, format!("invalid policy ({error})")))?;
        let mut secrets = Vec::new();
        for binding in section.bindings() {
            let name = &binding.name;
            let value = env::var(name).map_err(|_| {
                Failure::new(2, format!("missing secret environment variable {name}"))
            })?;
            if value.contains(['\r', '\n']) {
                return Err(Failure::new(2, format!("secret {name} contains a newline")));
            }
            secrets.push(
                Secret::new(name, value)
                    .map_err(|_| Failure::new(2, format!("secret {name} is empty")))?,
            );
            child.env(name, placeholder(PREFIX, name));
        }
        section
            .into_rules(secrets)
            .map_err(|_| Failure::new(2, "cannot build policy rules"))?
    } else {
        let hosts = options
            .allow
            .into_iter()
            .map(|value| {
                let text = value
                    .to_str()
                    .ok_or_else(|| Failure::new(2, "invalid --allow host rule"))?;
                HostRule::new(text).map_err(|_| Failure::new(2, "invalid --allow host rule"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Rules::new(hosts, vec![], vec![])
            .map_err(|_| Failure::new(2, "cannot build policy rules"))?
    };
    let relay = Relays::new(env::temp_dir(), PREFIX)
        .loopback(&rules, options.port)
        .map_err(|_| Failure::new(1, "cannot start proxy"))?;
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
        let file = tempfile::NamedTempFile::new()
            .map_err(|_| Failure::new(1, "cannot write proxy CA file"))?;
        fs::write(file.path(), pem).map_err(|_| Failure::new(1, "cannot write proxy CA file"))?;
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
    if options.json {
        child.stdout(Stdio::from(std::io::stderr()));
    }
    let status = child
        .status()
        .map_err(|_| Failure::new(1, "cannot run program"))?;
    drop(anchor);
    let exit = status.code().unwrap_or(1) as u8;
    let decisions = relay.close();
    if options.json {
        println!("{}", report(exit, &decisions));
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
