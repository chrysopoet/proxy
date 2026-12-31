//! Single-line fragments a policy editor can comment and annotate.

fn quote(text: &str) -> String {
    // JSON string escapes are also TOML basic string escapes. TOML
    // additionally forbids a literal DEL, even inside a quoted string.
    serde_json::Value::from(text)
        .to_string()
        .replace('\u{7f}', "\\u007f")
}

/// Write one hosts assignment in input order. This formats a proposal.
/// Use [crate::parse] to validate the completed section before use.
pub fn hosts_line<'a>(hosts: impl IntoIterator<Item = &'a str>) -> String {
    let list: Vec<_> = hosts.into_iter().map(quote).collect();
    format!("hosts = [{}]", list.join(", "))
}

/// Write a binding's header, name and hosts as three lines without
/// terminators. Only the name appears in the policy. As with [hosts_line],
/// the caller validates the whole section once assembled.
pub fn binding_lines<'a>(name: &str, hosts: impl IntoIterator<Item = &'a str>) -> [String; 3] {
    [
        "[[secrets]]".into(),
        format!("name = {}", quote(name)),
        hosts_line(hosts),
    ]
}
