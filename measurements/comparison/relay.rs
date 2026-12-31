//! Offline fixture only. Never enable the stand-in resolver in the installed command.
use poet_proxy::{Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::Relays;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: std::net::SocketAddr = std::env::args().nth(1).ok_or("missing origin")?.parse()?;
    if !addr.ip().is_loopback() {
        return Err("expected loopback origin".into());
    }
    let rules = Rules::new(
        vec![HostRule::new("127.0.0.1")?],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![Host::new("127.0.0.1")?],
        }],
        vec![Secret::new("TOKEN", "dummy-value")?],
    )?;
    let relay = Relays::new(".", "marker-")
        .resolve_locally_with(move |_| Ok(addr))
        .loopback(&rules, 0)?;
    println!("{}", relay.proxy_url());
    std::io::stdin().read_line(&mut String::new())?;
    relay.close();
    Ok(())
}
