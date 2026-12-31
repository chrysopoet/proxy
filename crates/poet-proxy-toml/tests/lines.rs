use poet_proxy_toml::{binding_lines, hosts_line, parse};

#[test]
fn proposed_lines_round_trip_without_granting_hosts_when_commented() {
    let mut lines = vec![hosts_line(["one.test", "*.two.test", "*"])];
    lines.extend(binding_lines("FIRST", ["one.test"]));
    lines.extend(binding_lines("SECOND", []));
    let commented: String = lines.iter().map(|line| format!("# {line}\n")).collect();
    let empty = parse(&commented).unwrap();
    assert!(empty.hosts().is_empty());
    assert!(empty.bindings().is_empty());

    let section = parse(&lines.join("\n")).unwrap();
    assert_eq!(section.hosts().len(), 3);
    assert_eq!(section.hosts()[1].text(), "*.two.test");
    assert_eq!(section.bindings().len(), 2);
    assert_eq!(section.bindings()[0].name, "FIRST");
    assert_eq!(section.bindings()[0].hosts[0].as_str(), "one.test");
    assert!(section.bindings()[1].hosts.is_empty());
    assert_eq!(hosts_line([]), "hosts = []");
}

#[test]
fn punctuation_and_controls_stay_inside_one_string() {
    let value = "\"\\#\r\n\t\u{7f}é";
    let lines = binding_lines(value, [value]);
    assert!(lines.iter().all(|line| !line.contains(['\n', '\r'])));
    let text = lines.join("\n");
    let table: toml::Table = toml::from_str(&text).unwrap();
    let binding = &table["secrets"][0];
    assert_eq!(binding["name"].as_str(), Some(value));
    assert_eq!(binding["hosts"][0].as_str(), Some(value));
    assert!(parse(&text).is_err());
}
