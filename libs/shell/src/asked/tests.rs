use alloc::string::ToString;

use super::*;
use crate::{Account, Host, Verb};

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
        "do /user/ana unlock",
        |asked| matches!(asked, Asked::OldUser(user, Some(_)) if user.name == "ana"),
    );
    reaches(
        "get /user/ana/note",
        |asked| matches!(asked, Asked::OldUser(user, None) if user.action == Account::Get),
    );
    reaches("do /net/tcp/10.0.2.2:7 send hello", |asked| {
        *asked == Asked::Send((Host::Address([10, 0, 2, 2]), 7), "hello")
    });
    reaches("get /net/dns/adkos.dev", |asked| {
        *asked == Asked::Names(Names::Lookup("adkos.dev"))
    });
    reaches("check sys", |asked| *asked == Asked::Check);
    reaches(
        "install disk sda",
        |asked| matches!(asked, Asked::Install(install) if install.disk == "sda"),
    );
    reaches(
        "run hello",
        |asked| matches!(asked, Asked::Run(launch) if launch.name == "hello"),
    );
    reaches("help", |asked| *asked == Asked::Help(Help::All));
    reaches("help user", |asked| *asked == Asked::Help(Help::Users));
    reaches("help sys", |asked| matches!(asked, Asked::Kernel(_)));
    reaches("ls proc", |asked| matches!(asked, Asked::Kernel(_)));
    reaches("get sys mem", |asked| matches!(asked, Asked::Kernel(_)));
    for line in ["ls", "ls /", "get /a.txt", "rm notes", "cd /apps"] {
        reaches(line, |asked| matches!(asked, Asked::File(_)));
    }
    reaches(
        "ls disk",
        |asked| matches!(asked, Asked::Old(Ok(command), _) if command.lists_disks()),
    );
    reaches(
        "get /sys/mem",
        |asked| matches!(asked, Asked::Old(Ok(command), _) if command.verb == Verb::Get),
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
    for line in ["run /user/ana/x", "help /user/ana"] {
        refused(line, |why| {
            *why == Refused::Form(Error::BadArguments, "/user/")
        });
    }
    refused("get /user/", |why| {
        *why == Refused::Form(Error::BadArguments, "/user/")
    });
    refused("do nothing", |why| {
        *why == Refused::Form(Error::BadArguments, "/net/tcp/")
    });
    refused("set /net/dns here", |why| {
        *why == Refused::Form(Error::BadArguments, "/net/dns")
    });
    refused("install", |why| {
        *why == Refused::Form(Error::BadArguments, "install disk")
    });
    refused("run", |why| {
        *why == Refused::Form(Error::BadArguments, "run ")
    });
    refused("help user ana", |why| matches!(why, Refused::Help(_)));
    refused("help \"", |why| matches!(why, Refused::Help(_)));
    refused("help sys \"", |why| matches!(why, Refused::Help(_)));
    refused("ls proc \"", |why| matches!(why, Refused::Kernel(_)));
    refused("get", |why| matches!(why, Refused::File(_)));
}

#[test]
fn a_line_of_the_first_spelling_says_what_to_type_instead() {
    let instead = |line| match ask(line) {
        Ok(Asked::Old(command, instead)) => (command, instead.to_string()),
        other => panic!("{line}: {other:?}"),
    };
    let (command, note) = instead("ls /sys/mem");
    assert!(command.is_ok());
    assert_eq!(note, "note: type ls sys mem; the form with / goes away\n");
    let (command, note) = instead("get /file/a.txt");
    assert!(command.is_ok());
    assert_eq!(
        note,
        "note: type get /a.txt; the form with /file goes away\n"
    );
    let (command, note) = instead("fly away");
    assert_eq!(command, Err(Refused::Form(Error::UnknownVerb, "help")));
    assert_eq!(note, "");
}

#[test]
fn a_refusal_names_the_forms_of_its_step_alone() {
    let refused = ask("install").unwrap_err().to_string();
    let start = "the line does not follow its command's form; type install disk";
    assert!(refused.starts_with(start), "{refused}");
    let forms = help::forms("install disk").count();
    assert_eq!(refused.matches(" or install disk").count(), forms - 1);
    let unknown = Refused::Form(Error::UnknownVerb, "help").to_string();
    assert_eq!(unknown, Error::UnknownVerb.to_string());
}
