//! Observe what the real Git HTTP transport sends, with no external accounts.
use base64::prelude::{Engine, BASE64_STANDARD};
use poet_proxy::{Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::Relays;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;

#[test]
fn git_headers() {
    for (basic, bound) in [(true, true), (true, false), (false, true), (false, false)] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let rules = Rules::new(
            vec![HostRule::new("git.test").unwrap()],
            vec![SecretBinding {
                name: "TOKEN".into(),
                hosts: if bound {
                    vec![Host::new("git.test").unwrap()]
                } else {
                    vec![]
                },
            }],
            vec![Secret::new("TOKEN", "dummy-value").unwrap()],
        )
        .unwrap();
        let relay = Relays::new(".", "marker-")
            .resolve_locally_with(move |_| Ok(addr))
            .loopback(&rules, 0)
            .unwrap();
        let origin = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut head).unwrap(), 0);
            }
            stream
                .write_all(b"HTTP/1.1 404 Missing\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            head
        });
        let dir = tempfile::tempdir().unwrap();
        let mut git = Command::new("git");
        git.current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("http_proxy", relay.proxy_url())
            .args(["-c", "credential.helper="]);
        let value = if bound { "dummy-value" } else { "marker-TOKEN" };
        let expected = if basic {
            git.args([
                "-c",
                "http.proactiveAuth=basic",
                "ls-remote",
                "http://user:marker-TOKEN@git.test/repo",
            ]);
            format!("Basic {}", BASE64_STANDARD.encode(format!("user:{value}")))
        } else {
            git.args([
                "-c",
                "http.extraHeader=Authorization: Bearer marker-TOKEN",
                "ls-remote",
                "http://git.test/repo",
            ]);
            format!("Bearer {value}")
        };
        let output = git.output().unwrap();
        let rows = relay.close();
        assert_eq!(rows.len(), 1, "{output:?}");
        let head = origin.join().unwrap();
        assert!(
            head.contains(&format!("Authorization: {expected}\r\n")),
            "{head}"
        );
        assert_eq!(rows[0].substitutions, usize::from(bound));
        assert!(!format!("{rows:?}{output:?}").contains("dummy-value"));
    }
}
