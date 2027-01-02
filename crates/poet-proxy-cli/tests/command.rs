//! End-to-end checks for the installed command.
use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_poet-proxy"))
}

#[test]
fn command_contract() {
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    let usage = String::from_utf8(help.stdout).unwrap();
    for flag in [
        "--allow",
        "--policy",
        "--json",
        "--port",
        "--version",
        "schema",
        "Exit codes",
    ] {
        assert!(usage.contains(flag), "help missing {flag}");
    }
    let schema = cli().arg("schema").output().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
    assert_eq!(value["input"], poet_proxy_toml::schema());
    let file = tempfile::NamedTempFile::new().unwrap();
    let run = || {
        let mut cmd = cli();
        cmd.args(["run", "--json", "--policy"])
            .arg(file.path())
            .args(["--port", "0", "--"]);
        cmd
    };
    std::fs::write(file.path(), "unknown = 'private'").unwrap();
    let bad = run().arg("missing-program").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad.stdout).contains("private"));
    std::fs::write(file.path(), "").unwrap();
    assert_eq!(
        run().arg("missing-program").output().unwrap().status.code(),
        Some(1)
    );
    std::fs::write(
        file.path(),
        r#"hosts = ["allowed.invalid"]
[[secrets]]
name = "DEMO_TOKEN"
hosts = ["allowed.invalid"]
"#,
    )
    .unwrap();
    assert_eq!(
        run()
            .env_remove("DEMO_TOKEN")
            .arg("missing-program")
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    #[cfg(unix)]
    {
        let output = run()
            .env("DEMO_TOKEN", "dummy-value")
            .args([
                "sh",
                "-ec",
                r#"
            test "$DEMO_TOKEN" = POET_PROXY_PLACEHOLDER_DEMO_TOKEN
            test -s "$POET_PROXY_CA"
            echo child-output
            curl -qsS --max-time 10 http://blocked.invalid/ http://allowed.invalid/
            exit 17
        "#,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(17), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("child-output"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("dummy-value"));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["exit"], 17);
        let rows = report["decisions"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["allowed"], false);
        assert_eq!(rows[1]["allowed_by"], "allowed.invalid");
        let text = cli()
            .args(["run", "--policy"])
            .arg(file.path())
            .env("DEMO_TOKEN", "dummy-value")
            .args(["--", "echo", "--json"])
            .output()
            .unwrap();
        assert_eq!(text.stdout, b"--json\n");
    }
}

#[test]
fn run_with_inline_allow() {
    // Missing both --policy and --allow is a usage error.
    let neither = cli().args(["run", "--", "echo", "hi"]).output().unwrap();
    assert_eq!(neither.status.code(), Some(2));

    // Combining --policy and --allow is a usage error.
    let file = tempfile::NamedTempFile::new().unwrap();
    let both = cli()
        .args(["run", "--policy"])
        .arg(file.path())
        .args(["--allow", "allowed.invalid", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(both.status.code(), Some(2));

    // Invalid host in --allow is a policy error.
    let invalid = cli()
        .args(["run", "--allow", "not a host", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));

    #[cfg(unix)]
    {
        // Zero-config inline allowlist with JSON report and multiple --allow flags.
        let output = cli()
            .env("NO_PROXY", "localhost,example.com")
            .args([
                "run",
                "--allow",
                "allowed.invalid",
                "--allow",
                "*.example.invalid",
                "--json",
                "--",
                "sh",
                "-ec",
                r#"
                    test -n "$HTTP_PROXY"
                    test -n "$HTTPS_PROXY"
                    test -z "$NO_PROXY"
                    test -z "$no_proxy"
                    curl -qsS --max-time 10 http://blocked.invalid/
                    curl -qsS --max-time 10 http://allowed.invalid/ http://sub.example.invalid/
                    exit 23
                "#,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(r#""code":"egress_denied""#),
            "expected self-teaching refusal in stderr: {stderr}"
        );
        assert!(
            stderr.contains(
                r#"hosts = [\"allowed.invalid\", \"*.example.invalid\", \"blocked.invalid\"]"#
            ),
            "expected policy_line hint in stderr: {stderr}"
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["exit"], 23);
        let rows = report["decisions"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[0]["host"], "blocked.invalid");
        assert_eq!(rows[0]["allowed"], false);
        assert_eq!(rows[1]["host"], "allowed.invalid");
        assert_eq!(rows[1]["allowed_by"], "allowed.invalid");
        assert_eq!(rows[2]["host"], "sub.example.invalid");
        assert_eq!(rows[2]["allowed_by"], "*.example.invalid");

        // Non-JSON mode preserves child stdout (including self-teaching refusal) and exits with child status.
        let text = cli()
            .args([
                "run",
                "--allow",
                "allowed.invalid",
                "--",
                "sh",
                "-ec",
                r#"
                    curl -qsS --max-time 10 http://blocked.invalid/
                    exit 9
                "#,
            ])
            .output()
            .unwrap();
        assert_eq!(text.status.code(), Some(9), "{text:?}");
        let body = String::from_utf8_lossy(&text.stdout);
        assert!(body.contains(r#""code":"egress_denied""#), "{body}");
        assert!(
            body.contains(r#"hosts = [\"allowed.invalid\", \"blocked.invalid\"]"#),
            "{body}"
        );
        let log = String::from_utf8_lossy(&text.stderr);
        assert!(
            log.contains("deny blocked.invalid:80 substitutions=0"),
            "{log}"
        );
    }
}

#[test]
fn version_and_subcommand_help() {
    let expected = format!("poet-proxy {}\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let out = cli().arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
        assert!(out.stderr.is_empty());
    }

    for args in [
        &["run", "--help"][..],
        &["run", "-h"][..],
        &["help", "run"][..],
    ] {
        let out = cli().args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        let usage = String::from_utf8(out.stdout).unwrap();
        assert!(usage.contains("--allow"), "{args:?}: {usage}");
        assert!(usage.contains("--policy"), "{args:?}: {usage}");
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn json_flag_detection_is_option_aware_and_valid_json() {
    // `--json` passed as the value of `--allow`, `--policy`, or `--port` must not enable JSON output.
    for args in [
        &["run", "--allow", "--json", "--", "echo", "hi"][..],
        &["run", "--policy", "--json", "--", "echo", "hi"][..],
        &["run", "--port", "--json", "--", "echo", "hi"][..],
    ] {
        let out = cli().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(
            out.stdout.is_empty(),
            "{args:?} unexpectedly wrote stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("poet-proxy:"),
            "{args:?}: {out:?}"
        );
    }

    // Usage errors with real `--json` emit a valid JSON error envelope.
    for args in [
        &["run", "--json"][..],
        &[
            "run",
            "--json",
            "--json",
            "--allow",
            "ok.invalid",
            "--",
            "echo",
            "hi",
        ][..],
        &["run", "--unknown", "--json", "--", "echo", "hi"][..],
    ] {
        let out = cli().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["exit"], 2);
        assert!(report["error"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(report["decisions"], serde_json::json!([]));
    }
}

#[test]
fn cli_errors_are_distinct_and_never_leak_secret_values() {
    let missing_file = cli()
        .args([
            "run",
            "--json",
            "--policy",
            "/nonexistent/poet-proxy-policy.toml",
            "--",
            "echo",
            "hi",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_file.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&missing_file.stdout).unwrap();
    assert_eq!(report["error"], "cannot read policy file");

    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        r#"hosts = ["allowed.invalid"]
[[secrets]]
name = "DEMO_TOKEN"
hosts = ["allowed.invalid"]
"#,
    )
    .unwrap();

    let missing_secret = cli()
        .args(["run", "--json", "--policy"])
        .arg(file.path())
        .env_remove("DEMO_TOKEN")
        .args(["--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(missing_secret.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&missing_secret.stdout).unwrap();
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|s| s.contains("DEMO_TOKEN") && s.contains("missing")),
        "{report}"
    );

    let empty_secret = cli()
        .args(["run", "--json", "--policy"])
        .arg(file.path())
        .env("DEMO_TOKEN", "")
        .args(["--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(empty_secret.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&empty_secret.stdout).unwrap();
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|s| s.contains("DEMO_TOKEN") && s.contains("empty")),
        "{report}"
    );

    let newline_secret = cli()
        .args(["run", "--json", "--policy"])
        .arg(file.path())
        .env("DEMO_TOKEN", "top-secret-value\nsecond-line")
        .args(["--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(newline_secret.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&newline_secret.stdout);
    let stderr = String::from_utf8_lossy(&newline_secret.stderr);
    assert!(!stdout.contains("top-secret-value") && !stderr.contains("top-secret-value"));
    assert!(!stdout.contains("second-line") && !stderr.contains("second-line"));
    let report: serde_json::Value = serde_json::from_slice(&newline_secret.stdout).unwrap();
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|s| s.contains("DEMO_TOKEN") && s.contains("newline")),
        "{report}"
    );

    let bad_allow = cli()
        .args(["run", "--json", "--allow", "not a host", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad_allow.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&bad_allow.stdout).unwrap();
    assert_eq!(report["error"], "invalid --allow host rule");
}
