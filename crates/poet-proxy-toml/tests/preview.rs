use poet_proxy::{Host, HostRule, Rules};
use poet_proxy_toml::preview;

#[test]
fn replay() {
    let old = Rules::new(vec![HostRule::new("old.test").unwrap()], vec![], vec![]).unwrap();
    let row = |name, port| old.decide(&Host::new(name).unwrap(), port, "/private");
    let mut private = row("new.test", 443);
    private.address = Some("127.0.0.1".parse().unwrap());
    let trace = [
        row("old.test", 80),
        row("new.test", 443),
        row("new.test", 8443),
        private,
    ];
    let text = "hosts = [\n '*',\n '*.test',\n 'new.test'\n]";
    let effects = preview(text, &trace).unwrap();
    assert!(!effects[0].newly_permitted());
    assert_eq!(effects[0].winner.as_ref().unwrap().line, 3);
    assert!(effects[1].newly_permitted());
    assert_eq!(effects[1].winner.as_ref().unwrap().line, 4);
    assert_eq!(effects[1].shadowed.len(), 2);
    assert_eq!(effects[1].shadowed[0].rule, "*");
    assert!(!effects[2].permitted);
    assert!(!effects[3].permitted);
    assert!(!preview("", &trace).unwrap()[0].permitted);
    assert!(preview("hosts = 3", &trace).is_err());
    assert!(!format!("{effects:?}").contains("private"));
}
