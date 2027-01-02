//! The dependency rule of the architecture principles, read from each crate's manifest: the core
//! depends on nothing, the relay and the TOML format each on the core only, and the consumer on
//! nothing.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// The poet-proxy crates each crate may depend on in its normal `[dependencies]` sections.
fn allowed(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        // ADR egress-relay: the core depends on nothing.
        "poet-proxy" => &[],
        "poet-proxy-relay" => &["poet-proxy"],
        // ADR network-policy: the format of the network section is an adapter of the core.
        "poet-proxy-toml" => &["poet-proxy"],
        "poet-proxy-consumer" => &[],
        "poet-proxy-cli" => &["poet-proxy", "poet-proxy-relay", "poet-proxy-toml"],
        "poet-proxy-testkit" => &[],
        other => panic!("crate '{other}' has no dependency rule; add one with its ADR"),
    }
}

fn crates_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The names in a manifest's normal dependency sections (not dev-dependencies).
fn normal_dependencies(manifest: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut in_normal = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            // A dependency for one system is still a dependency.
            in_normal = line == "[dependencies]"
                || (line.starts_with("[target.") && line.ends_with(".dependencies]"));
            continue;
        }
        let name = line.split(['=', '.', ' ']).next().unwrap_or("").trim();
        if in_normal && !name.is_empty() && !name.starts_with('#') {
            found.insert(name.to_string());
        }
    }
    found
}

fn manifests() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(crates_dir()).expect("read crates/") {
        let dir = entry.expect("crate directory").path();
        let Ok(manifest) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        found.push((
            dir.file_name().unwrap().to_string_lossy().into_owned(),
            manifest,
        ));
    }
    found
}

#[test]
fn every_crate_depends_only_on_its_allowed_crates() {
    let crates = manifests();
    for (name, manifest) in &crates {
        let workspace: BTreeSet<String> = normal_dependencies(manifest)
            .into_iter()
            .filter(|dependency| dependency.starts_with("poet-proxy"))
            .collect();
        let expected: BTreeSet<String> = allowed(name).iter().map(|s| s.to_string()).collect();
        assert_eq!(
            workspace, expected,
            "{name} depends on crates its rule does not allow"
        );
    }
    assert_eq!(crates.len(), 6, "every crate in crates/ must have a rule");
}

#[test]
fn the_core_and_the_consumer_depend_on_nothing() {
    let crates = manifests();
    let of = |name: &str| {
        let (_, manifest) = crates.iter().find(|(n, _)| n == name).unwrap();
        normal_dependencies(manifest)
    };
    assert_eq!(of("poet-proxy"), BTreeSet::new());
    assert_eq!(of("poet-proxy-consumer"), BTreeSet::new());
}

#[test]
fn only_the_relay_takes_the_tls_crates() {
    for (name, manifest) in manifests() {
        let dependencies = normal_dependencies(&manifest);
        for tls in ["rustls", "rcgen", "webpki-roots"] {
            assert_eq!(
                dependencies.contains(tls),
                name == "poet-proxy-relay",
                "{name} {tls}"
            );
        }
    }
}

#[test]
fn only_the_toml_format_takes_the_toml_and_serde_crates() {
    for (name, manifest) in manifests() {
        let dependencies = normal_dependencies(&manifest);
        for format in ["toml", "serde"] {
            assert_eq!(
                dependencies.contains(format),
                name == "poet-proxy-toml",
                "{name} {format}"
            );
        }
        assert_eq!(
            dependencies.contains("serde_json"),
            matches!(name.as_str(), "poet-proxy-toml" | "poet-proxy-cli"),
            "{name} serde_json"
        );
    }
}

fn collect_rust_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rust_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_crate_has_unsafe_code() {
    for (name, _) in manifests() {
        let mut sources = Vec::new();
        collect_rust_files(&crates_dir().join(&name).join("src"), &mut sources);
        for path in sources {
            let text = fs::read_to_string(&path).unwrap();
            assert!(
                !text.lines().any(|line| !line.trim_start().starts_with("//")
                    && (line.contains("unsafe {") || line.contains("unsafe fn"))),
                "{} has unsafe code",
                path.display()
            );
        }
    }
}

/// Every library crate warns on a public item without documentation, which clippy with warnings as
/// errors turns into a failure.
#[test]
fn every_library_crate_warns_on_missing_docs() {
    for name in ["poet-proxy", "poet-proxy-relay", "poet-proxy-toml"] {
        let lib = fs::read_to_string(crates_dir().join(name).join("src/lib.rs")).unwrap();
        assert!(lib.contains("#![warn(missing_docs)]"), "{name}");
    }
}
