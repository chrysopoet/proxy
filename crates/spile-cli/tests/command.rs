//! End-to-end checks for the installed command.
use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_spile"))
}

#[test]
fn command_contract() {
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    let usage = String::from_utf8(help.stdout).unwrap();
    for flag in ["--policy", "--json", "--port", "schema", "Exit codes"] {
        assert!(usage.contains(flag));
    }
    let schema = cli().arg("schema").output().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
    assert_eq!(value["input"], spile_toml::schema());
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
            test "$DEMO_TOKEN" = SPILE_PLACEHOLDER_DEMO_TOKEN
            test -s "$SPILE_CA"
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
