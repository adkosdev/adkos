extern crate std;

use std::string::ToString;

use super::*;

const HERE: Host<'static> = Host::Address([10, 0, 2, 2]);

#[test]
fn each_line_names_what_it_asks() {
    for (line, asked) in [
        ("get net dns adkos.test", Ask::Lookup("adkos.test")),
        ("get network dns adkos.test", Ask::Lookup("adkos.test")),
        (
            "set net dns server=10.0.2.2:5353",
            Ask::Server {
                address: [10, 0, 2, 2],
                port: 5353,
            },
        ),
        (
            "ping 10.0.2.2:80",
            Ask::Ping(Peer {
                host: HERE,
                port: 80,
            }),
        ),
        (
            "ping net adkos.test:443",
            Ask::Ping(Peer {
                host: Host::Name("adkos.test"),
                port: 443,
            }),
        ),
    ] {
        assert_eq!(ask(line), Some(Ok(asked)), "{line}");
    }
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "",
        "ls proc",
        "get ./net",
        "help net",
        "run a with net",
        "net",
    ] {
        assert_eq!(ask(line), None, "{line}");
    }
}

#[test]
fn a_line_it_cannot_take_says_what_to_type() {
    for (line, refused) in [
        ("ls net", Refused::NotBuilt),
        ("get net dns", Refused::NotBuilt),
        ("get net dns a/b", Refused::NotBuilt),
        ("get net dns a b", Refused::NotBuilt),
        ("get net if eth0", Refused::NotBuilt),
        ("ping net", Refused::Peer),
        ("ping 10.0.2.2", Refused::Peer),
        ("ping 10.0.2.2:0", Refused::Peer),
        ("ping 10.0.2.2:65536", Refused::Peer),
        ("ping 10.0.2:80", Refused::Peer),
        ("ping 10.0.2.2.1:80", Refused::Peer),
        ("ping 10.0.2.300:80", Refused::Peer),
        ("ping a/b:80", Refused::Peer),
        ("ping :80", Refused::Peer),
        ("ping a:80 b:80", Refused::Peer),
        ("ping a:80 count=3", Refused::Peer),
        ("set net dns", Refused::Server),
        ("set net dns server=10.0.2.2", Refused::Server),
        ("set net dns server=adkos.test:53", Refused::Server),
        (
            "set net dns server=1.2.3.4:53 server=1.2.3.4:53",
            Refused::Server,
        ),
        ("set net dns port=53", Refused::Server),
        ("set net dns 1.2.3.4:53", Refused::Server),
        ("ping a:80 --json", Refused::NotHere),
        ("get net dns a | count", Refused::NotHere),
        ("get net dns a > b", Refused::NotHere),
        ("ping", Refused::Grammar(grammar::Error::NoObject("ping"))),
        ("get net \"dns", Refused::Grammar(grammar::Error::OpenQuote)),
    ] {
        assert_eq!(ask(line), Some(Err(refused)), "{line}");
    }
    assert!(
        Refused::NotBuilt
            .to_string()
            .starts_with("only get net dns")
    );
    assert!(Refused::Peer.to_string().contains("ping example.org:443"));
    assert!(Refused::Server.to_string().contains("server=9.9.9.9:53"));
    assert!(Refused::NotHere.to_string().starts_with("options, |"));
    let grammar = grammar::Error::OpenQuote;
    assert_eq!(Refused::Grammar(grammar).to_string(), grammar.to_string());
}
