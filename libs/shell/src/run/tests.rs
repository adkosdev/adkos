extern crate std;

use std::string::ToString;

use super::*;

fn place(path: &str) -> Place {
    Place::root().join(path).unwrap()
}

fn asked(line: &str) -> Option<Result<Launch<'_>, Refused<'_>>> {
    ask(line, &place("/apps"))
}

const HELLO: Launch<'static> = Launch {
    program: Program::Named("hello"),
    argument: 0,
    grant: None,
    memory: 0,
};

#[test]
fn a_line_names_a_program_and_what_it_is_lent() {
    let with = |grant| Launch {
        grant: Some(grant),
        ..HELLO
    };
    for (line, launch) in [
        ("run hello", HELLO),
        ("hello", HELLO),
        (
            "run hello 3",
            Launch {
                argument: 3,
                ..HELLO
            },
        ),
        (
            "hello 3 memory=4M",
            Launch {
                argument: 3,
                memory: 4 << 20,
                ..HELLO
            },
        ),
        (
            "run ./tool",
            Launch {
                program: Program::File(place("/apps/tool")),
                ..HELLO
            },
        ),
        (
            "run /bin/tool",
            Launch {
                program: Program::File(place("/bin/tool")),
                ..HELLO
            },
        ),
        ("run hello with net", with(Grant::Network)),
        ("hello with a.txt", with(Grant::File(place("/apps/a.txt")))),
        (
            "run hello with ./net",
            with(Grant::File(place("/apps/net"))),
        ),
        ("run hello with ~/note", with(Grant::Item("note"))),
        (
            "run hello memory=1T with /a",
            Launch {
                memory: MAX_MEMORY,
                ..with(Grant::File(place("/a")))
            },
        ),
    ] {
        assert_eq!(asked(line), Some(Ok(launch)), "{line}");
    }
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in ["", "ls proc", "get run", "help", "net", "ls \"open"] {
        assert_eq!(asked(line), None, "{line}");
    }
}

#[test]
fn a_line_it_cannot_take_says_what_to_type() {
    let refuses = |line, expected: fn(&Refused<'_>) -> bool| {
        let asked = asked(line).unwrap().unwrap_err();
        assert!(expected(&asked), "{line}: {asked:?}");
        assert!(!asked.to_string().is_empty());
    };
    for line in ["run", "run hello with", "run hello \"open"] {
        refuses(line, |why| matches!(why, Refused::Grammar(_)));
    }
    for line in ["run hello x", "run hello 1 2", "run hello -1"] {
        refuses(line, |why| *why == Refused::Argument);
    }
    for line in [
        "delete a.txt",
        "delete a b",
        "delete --dry",
        "delete | count",
    ] {
        refuses(line, |why| *why == Refused::NoCommand("delete"));
        let text = asked(line).unwrap().unwrap_err().to_string();
        assert!(text.starts_with("delete is not a command"), "{text}");
        assert!(text.ends_with("type help"), "{text}");
    }
    for line in [
        "run hello with sys mem",
        "run hello with net dns",
        "run hello with a, b",
        "run hello with ~",
        "run hello with ~/a/b",
    ] {
        refuses(line, |why| *why == Refused::Grant);
    }
    for line in [
        "run hello memory=0",
        "run hello memory=lots",
        "run hello memory=1025G",
        "run hello memory=99999999999T",
    ] {
        refuses(line, |why| *why == Refused::Memory);
    }
    for line in [
        "run hello size=1",
        "run hello memory=1M memory=1M",
        "run hello --dry",
        "run hello | count",
        "run hello > a.txt",
    ] {
        refuses(line, |why| *why == Refused::NotHere);
    }
    for line in ["run ./*", "run ~/tool", "hello with *.txt"] {
        refuses(line, |why| matches!(why, Refused::Path(_)));
    }
}

#[test]
fn a_program_is_lent_at_most_max_memory() {
    for (bytes, fits) in [
        (MAX_MEMORY, true),
        (MAX_MEMORY + 1, false),
        (MAX_MEMORY * 10, false),
        (u64::MAX, false),
    ] {
        let line = std::format!("run hello memory={bytes}");
        let memory = asked(&line).unwrap().map(|launch| launch.memory);
        let expected = if fits {
            Ok(bytes)
        } else {
            Err(Refused::Memory)
        };
        assert_eq!(memory, expected, "{line}");
    }
    let over = std::format!("run hello memory={}0", u64::MAX);
    assert_eq!(asked(&over), Some(Err(Refused::Memory)));
}
