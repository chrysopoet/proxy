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
