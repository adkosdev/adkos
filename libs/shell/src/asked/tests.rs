use alloc::string::ToString;

use super::*;
use crate::Account;

fn ask(line: &str) -> Result<Asked<'_>, Refused<'_>> {
    asked(line, &Place::root())
}

#[test]
fn each_line_reaches_its_own_step() {
    let reaches = |line, expected: fn(&Asked<'_>) -> bool| {
        let asked = ask(line);
        assert!(asked.as_ref().is_ok_and(expected), "{line}: {asked:?}");
    };
    reaches(
        "unlock user ana",
        |asked| matches!(asked, Asked::User(user) if user.request.action == Account::Unlock),
    );
    reaches(
        "get ~/note",
        |asked| matches!(asked, Asked::Home(request) if request.item == "note"),
    );
    reaches("get net dns adkos.dev", |asked| {
        *asked == Asked::Net(net::Ask::Lookup("adkos.dev"))
    });
    reaches("check sys", |asked| *asked == Asked::Disk(disk::Ask::Check));
    reaches("set disk password", |asked| {
        *asked == Asked::Disk(disk::Ask::Password)
    });
    reaches(
        "install disk sda",
        |asked| matches!(asked, Asked::Disk(disk::Ask::Install(install)) if install.disk == "sda"),
    );
    reaches(
        "erase disk sda",
        |asked| matches!(asked, Asked::Disk(disk::Ask::Erase(erase)) if erase.disk == "sda"),
    );
    for line in ["run hello", "hello"] {
        reaches(
            line,
            |asked| matches!(asked, Asked::Run(launch) if launch.program == run::Program::Named("hello")),
        );
    }
    reaches("help", |asked| *asked == Asked::Help(Help::All));
    reaches("help user", |asked| *asked == Asked::Help(Help::Users));
    reaches("help sys", |asked| matches!(asked, Asked::Records(_)));
    reaches("ls proc", |asked| matches!(asked, Asked::Records(_)));
    reaches("get sys mem", |asked| matches!(asked, Asked::Records(_)));
    for line in ["ls", "ls /", "get /a.txt", "rm notes", "cd /apps"] {
        reaches(line, |asked| matches!(asked, Asked::File(_)));
    }
    reaches(
        "ls disk",
        |asked| matches!(asked, Asked::Records(query) if query.on_disks()),
    );
    reaches("disk", |asked| *asked == Asked::Help(Help::Disks));
    reaches(
        "get /sys/mem",
        |asked| matches!(asked, Asked::File(request) if request.at.as_str() == "/sys/mem"),
    );
}

/// A line that starts as one step's never falls through to another, which
/// could run something else than what was meant.
#[test]
fn a_line_that_does_not_follow_its_step_is_refused_there() {
    let refused = |line, expected: fn(&Refused<'_>) -> bool| {
        let asked = ask(line);
        assert!(asked.as_ref().is_err_and(expected), "{line}: {asked:?}");
    };
    for line in ["unlock user", "run user", "install user"] {
        refused(line, |why| matches!(why, Refused::User(_)));
    }
    for line in ["get ~", "new ~/note text=words", "set ~/note words"] {
        refused(line, |why| matches!(why, Refused::Home(_)));
    }
    for line in ["ls ~", "cp ~/note a.txt", "cd ~/docs"] {
        refused(line, |why| *why == Refused::File(files::Refused::Home));
    }
    for line in ["ping net", "ls net", "set net dns here"] {
        refused(line, |why| matches!(why, Refused::Net(_)));
    }
    for line in ["run a b", "do nothing", "hello with sys"] {
        refused(line, |why| matches!(why, Refused::Run(_)));
    }
    refused("install disk", |why| matches!(why, Refused::Disk(_)));
    refused("help user ana", |why| matches!(why, Refused::Help(_)));
    refused("get sys", |why| matches!(why, Refused::Records(_)));
    refused("get a b", |why| matches!(why, Refused::File(_)));
    for line in [
        "",
        "get",
        "ping",
        "install",
        "Fly away",
        "help \"",
        "ls | bogus",
    ] {
        refused(line, |why| matches!(why, Refused::Grammar(_)));
    }
    for line in [
        "stop proc 7",
        "watch proc",
        "ls svc",
        "svc",
        "rm proc 7",
        "edit a",
    ] {
        refused(line, |why| *why == Refused::NotBuilt);
    }
}

#[test]
fn a_line_no_step_runs_says_where_to_look() {
    let said = |line| ask(line).unwrap_err().to_string();
    assert_eq!(
        said("stop proc 7"),
        "the shell cannot do that yet; help lists what it can"
    );
    assert!(said("Fly away").starts_with("Fly is not a command; type help"));
}

#[test]
fn a_mistyped_line_on_a_user_is_refused_without_repeating_a_word_of_it() {
    for line in [
        "new users ana hunter2",
        "set usr ana hunter2",
        "unlock usr ana \"hunter2",
        "new user ana hunter2",
        "ls user ana hunter2",
        "ls user a/hunter2",
        "get user hunter2",
    ] {
        let refused = ask(line).unwrap_err();
        assert!(matches!(refused, Refused::User(_)), "{line}: {refused:?}");
        assert!(!refused.to_string().contains("hunter2"), "{line}");
    }
    assert!(matches!(ask("rm usr"), Ok(Asked::File(_))));
}

#[test]
fn a_mistyped_line_with_a_text_below_home_is_refused_without_repeating_it() {
    for line in [
        "run ~/a text=pin|4321",
        "run hello with ~/a text=4321",
        "stat ~/a text=4321",
    ] {
        let refused = asked(line, &Place::root()).unwrap_err();
        assert!(!format!("{refused}").contains("4321"), "{line}");
        assert_eq!(refused, Refused::Home(home::Refused::Form), "{line}");
    }
}

#[test]
fn a_mistyped_line_on_the_disk_never_repeats_its_password() {
    for line in [
        "set disk password hunter2",
        "ste disk password hunter2",
        "disk password hunter2",
        "set password disk hunter2",
        "set disk-password hunter2",
    ] {
        let refused = ask(line).unwrap_err();
        assert!(matches!(refused, Refused::Disk(_)), "{line}: {refused:?}");
    }
}
