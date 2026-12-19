extern crate std;

use std::string::{String, ToString};

use super::{
    Account, Command, Echo, Error, Host, Install, InstallMode, Launch, Names, Request, Verb,
    account, checks_the_machine, connection, install, launch, machine_problem, names,
};

const PROC: &str = "id=7 handles=2\nid=8 handles=3\nid=9 handles=3\nid=10 handles=1\n";
const DEV: &str = "name=display kind=display width=1280\nname=serial kind=ports base=0x3f8\n";

fn run(line: &str, records: &str) -> Result<String, Error> {
    let command = Command::parse(line)?;
    let mut out = String::new();
    command.render(records, &mut out)?;
    Ok(out)
}

#[test]
fn commands_name_the_path_they_query() {
    let query = |line| Command::parse(line).map(|command| command.query());
    assert_eq!(query("ls"), Ok(Some("/")));
    assert_eq!(query("ls /proc | count"), Ok(Some("/proc")));
    assert_eq!(query("get /sys/mem free"), Ok(Some("/sys/mem")));
    assert_eq!(query(" help "), Ok(None));
    assert_eq!(query("help /dev"), Ok(Some("/dev")));
    assert_eq!(query("rm /proc/9"), Err(Error::ReadOnly));
    assert_eq!(query("del /proc/9"), Err(Error::UnknownVerb));
    assert_eq!(query(""), Err(Error::UnknownVerb));
    for line in ["get", "ls /proc id", "help /a /b", "get /a b c"] {
        assert_eq!(query(line), Err(Error::BadArguments), "{line}");
    }
}

#[test]
fn filters_keep_sort_cut_and_count_records() {
    assert_eq!(run("ls /proc", PROC).unwrap(), PROC);
    assert_eq!(
        run(
            "ls /proc | where handles >= 2 | sort id desc | first 2 | pick id",
            PROC
        )
        .unwrap(),
        "id=9\nid=8\n"
    );
    assert_eq!(
        run("ls /proc | sort id | first 1", PROC).unwrap(),
        "id=7 handles=2\n"
    );
    assert_eq!(
        run("ls /proc | where handles != 3 | count", PROC).unwrap(),
        "count=2\n"
    );
    assert_eq!(
        run("ls /dev | where kind = ports | pick base name", DEV).unwrap(),
        "base=0x3f8 name=serial\n"
    );
    assert_eq!(
        run("ls /dev | where base < 0x400 | pick name", DEV).unwrap(),
        "name=serial\n"
    );
    assert_eq!(
        run("ls /dev | sort base", DEV).unwrap().lines().next(),
        Some("name=serial kind=ports base=0x3f8")
    );
    for line in [
        "ls | where id ~ 1",
        "ls | sort id up",
        "ls | first x",
        "ls | count | first 1",
        "ls | where id",
        "ls | jump",
    ] {
        assert_eq!(run(line, PROC), Err(Error::BadFilter), "{line}");
    }
}

#[test]
fn get_reads_fields_and_help_describes_paths() {
    assert_eq!(
        run("get /sys/mem free", "name=mem free=512").unwrap(),
        "512\n"
    );
    assert_eq!(
        run("get /sys/mem used", "name=mem free=512"),
        Err(Error::NoField)
    );
    assert_eq!(run("help /empty", "").unwrap(), "fields:\n");
    assert_eq!(run("help /proc", PROC).unwrap(), "fields: id handles\n");
    let many = "id=1\n".repeat(super::MAX_RECORDS + 1);
    assert_eq!(run("ls", &many), Err(Error::TooManyRecords));
}

#[test]
fn file_commands_name_their_path_and_text() {
    let parse = |line| {
        Command::parse(line).map(|command| {
            (
                command.verb,
                command.file(),
                command.text(),
                command.directory(),
            )
        })
    };
    assert_eq!(
        parse("set /file/a.txt hello | world"),
        Ok((Verb::Set, Some("/a.txt"), "hello | world", false))
    );
    assert_eq!(
        parse("new /file/docs dir"),
        Ok((Verb::New, Some("/docs"), "", true))
    );
    assert_eq!(
        parse("rm /file/docs"),
        Ok((Verb::Remove, Some("/docs"), "", false))
    );
    assert_eq!(
        parse("mv /file/a.txt /file/docs/b.txt"),
        Ok((Verb::Move, Some("/a.txt"), "/docs/b.txt", false))
    );
    assert_eq!(parse("ls /file"), Ok((Verb::Ls, Some("/"), "", false)));
    assert_eq!(parse("ls /filet"), Ok((Verb::Ls, None, "", false)));
    for (line, error) in [
        ("set /sys/mem 1", Error::ReadOnly),
        ("new /file/x file", Error::BadArguments),
        ("rm", Error::BadArguments),
        ("mv /file/a", Error::BadArguments),
        ("mv /file/a /sys/b", Error::ReadOnly),
        ("mv /file/a /file/b | count", Error::BadArguments),
        ("rm /file/x | count", Error::BadArguments),
        ("set ", Error::BadArguments),
    ] {
        assert_eq!(parse(line), Err(error), "{line}");
    }
    assert_eq!(run("set /file/a b", "").unwrap(), "ok\n");
}

#[test]
fn run_takes_a_program_and_an_optional_number() {
    assert_eq!(launch("ls /proc"), None);
    let run = |name, argument, grant| {
        Some(Ok(Launch {
            name,
            argument,
            grant,
            memory: 0,
        }))
    };
    assert_eq!(launch("  run hello "), run("hello", 0, None));
    assert_eq!(launch("run fault 2"), run("fault", 2, None));
    assert_eq!(
        launch("run shout with /file/a"),
        run("shout", 0, Some("/file/a"))
    );
    assert_eq!(
        launch("run shout 4 with /user/ana/b"),
        run("shout", 4, Some("/user/ana/b"))
    );
    assert_eq!(
        launch("run fetch 80 with /net"),
        run("fetch", 80, Some("/net"))
    );
    for line in [
        "run",
        "run fault x",
        "run a 1 2",
        "run a with /sys/mem",
        "run a with",
        "run a 1 with /file/a b",
        "run a 1 by /file/a",
    ] {
        assert_eq!(launch(line), Some(Err(Error::BadArguments)));
    }
}

#[test]
fn do_sends_text_to_a_tcp_peer() {
    assert_eq!(connection("run hello"), None);
    assert_eq!(
        connection(" do /net/tcp/10.0.2.2:8080 send hola adkos "),
        Some(Ok(((Host::Address([10, 0, 2, 2]), 8080), "hola adkos")))
    );
    assert_eq!(
        connection("do /net/tcp/adkos.test:7 send x"),
        Some(Ok(((Host::Name("adkos.test"), 7), "x")))
    );
    for line in [
        "do /net/tcp/10.0.2.2:8080",
        "do /net/tcp/10.0.2.2:0 send x",
        "do /net/tcp/10.0.2:80 send x",
        "do /net/tcp/10.0.2.2.1:80 send x",
        "do /net/tcp/10.0.2.300:80 send x",
        "do /net/udp/10.0.2.2:80 send x",
        "do /net/tcp/10.0.2.2:80 get x",
        "do /net/tcp/10.0.2.2:80 send ",
        "do /net/tcp/a/b:80 send x",
    ] {
        assert_eq!(connection(line), Some(Err(Error::BadArguments)), "{line}");
    }
}

#[test]
fn dns_lookups_and_the_server_are_set_through_net_dns() {
    assert_eq!(names("get /file/a"), None);
    assert_eq!(names("ls /net/dns"), None);
    assert_eq!(
        names(" get /net/dns/adkos.test "),
        Some(Ok(Names::Lookup("adkos.test")))
    );
    assert_eq!(
        names("set /net/dns 10.0.2.2:5353"),
        Some(Ok(Names::Server([10, 0, 2, 2], 5353)))
    );
    for line in [
        "get /net/dns/",
        "get /net/dns/a/b",
        "set /net/dns 10.0.2.2",
        "set /net/dns 10.0.2.2:0",
        "set /net/dns x:53",
        "set /net/dns",
        "set /net/dns 1.2.3.4:53 more",
    ] {
        assert_eq!(names(line), Some(Err(Error::BadArguments)), "{line}");
    }
}

#[test]
fn user_commands_name_the_user_the_item_and_hide_passwords() {
    let request = |action, name, item, text| {
        Some(Ok(Request {
            action,
            name,
            item,
            text,
        }))
    };
    assert_eq!(
        account("do /user/ana create"),
        request(Account::Create, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana unlock"),
        request(Account::Unlock, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana lock"),
        request(Account::Lock, "ana", "", "")
    );
    assert_eq!(
        account("set /user/ana/notes hello  there"),
        request(Account::Set, "ana", "notes", "hello  there")
    );
    assert_eq!(
        account("get /user/ana/notes"),
        request(Account::Get, "ana", "notes", "")
    );
    assert_eq!(
        account("set --keep /user/ana/token abc"),
        request(Account::Keep, "ana", "token", "abc")
    );
    assert_eq!(
        account("keep /user/ana/token abc"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("get --keep /user/ana/token"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("set --keep /file/token abc"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(account("set /file/token abc"), None);
    assert_eq!(
        account("set  --keep  /user/ana/token abc"),
        request(Account::Keep, "ana", "token", "abc")
    );
    assert_eq!(
        account("set --keep /user/ana"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do --keep /user/ana lock"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana recover"),
        request(Account::Recover, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana password"),
        request(Account::Password, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana new-recovery"),
        request(Account::RenewRecovery, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana recover 12ab-34cd new"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana/notes lock"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana create two words"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana unlock pw"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana password old new"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana lock now"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(account("get /user/ana"), Some(Err(Error::BadArguments)));
    assert_eq!(account("get /user//notes"), Some(Err(Error::BadArguments)));
    assert_eq!(account("get /file/notes"), None);
    assert_eq!(account("help"), None);
}

#[test]
fn echo_never_shows_what_follows_a_user_action() {
    let echo = |line| Echo(line).to_string();
    assert_eq!(echo("do /user/ana unlock hunter2"), "do /user/ana unlock");
    assert_eq!(
        echo("do  /user/ana   password a b"),
        "do /user/ana password"
    );
    assert_eq!(echo("do --keep /user/ana unlock pw"), "do --keep");
    assert_eq!(echo("do /user/ana hunter2"), "do /user/ana");
    assert_eq!(echo("do /user/ana lock"), "do /user/ana lock");
    assert_eq!(echo("set /user/ana/notes hi there"), "set /user/ana/notes");
    assert_eq!(echo("set /svc/usb/speed 2"), "set /svc/usb/speed 2");
    assert_eq!(
        echo("set /file/to-do ask /user/ana"),
        "set /file/to-do ask /user/ana"
    );
    assert_eq!(echo("set  /user/ana/pin   4321 "), "set /user/ana/pin");
    assert_eq!(
        echo("set --keep --keep /user/ana/pin 4321"),
        "set --keep --keep"
    );
    assert_eq!(echo("set /user/"), "set /user/");
    assert_eq!(echo("do /svc/usb restart now"), "do /svc/usb restart now");
}

#[test]
fn an_items_text_is_neither_echoed_nor_remembered() {
    let remembered = |line: &str| {
        Echo(line)
            .to_string()
            .split_whitespace()
            .eq(line.split_whitespace())
    };
    for (line, shown) in [
        ("set /user/ana/pin 4321", "set /user/ana/pin"),
        (
            "set --keep /user/ana/card 5500 0000 0000 0004",
            "set --keep /user/ana/card",
        ),
    ] {
        let Some(Ok(request)) = account(line) else {
            panic!("{line} is not an item write");
        };
        assert!(!request.text.is_empty());
        assert_eq!(Echo(line).to_string(), shown);
        assert!(!remembered(line), "{line} would stay in the history");
    }
}

#[test]
fn ls_disk_asks_install_and_filters_its_records() {
    let listing = Command::parse("ls disk | where own = no | pick name serial").unwrap();
    assert!(listing.lists_disks());
    let records = "name=nvme0 size=512 serial=3456 own=yes model=A\n\
                   name=sata0 size=1024 serial=0001 own=no model=B_C\n";
    let mut out = String::new();
    listing.render(records, &mut out).unwrap();
    assert_eq!(out, "name=sata0 serial=0001\n");
    assert!(!Command::parse("get disk").unwrap().lists_disks());
    assert!(!Command::parse("ls /disk").unwrap().lists_disks());
}

#[test]
fn a_serial_number_cannot_forge_the_fields_of_a_disk() {
    let mut records = String::new();
    super::disk_record(
        &mut records,
        ("sata0", 512),
        "A own=yes",
        false,
        "Some Disk",
    )
    .unwrap();
    assert_eq!(
        records,
        "name=sata0 size=512 serial=A_own=yes own=no model=Some_Disk\n"
    );
    assert_eq!(
        run("ls disk | where own = no | pick name", &records),
        Ok("name=sata0\n".into())
    );
}

#[test]
fn every_mode_but_strict_warns_before_an_install() {
    assert_eq!(InstallMode::Strict.warning(), None);
    for mode in [InstallMode::NoIommu, InstallMode::UnprovenTpm] {
        assert!(mode.warning().is_some_and(|text| text.contains("not")));
    }
}

#[test]
fn install_disk_takes_a_name_and_flags() {
    let plain = Install {
        disk: "nvme0",
        dry: false,
        mode: InstallMode::Strict,
    };
    assert_eq!(install("install disk nvme0"), Some(Ok(plain)));
    assert_eq!(install("install disk nvme0 --force"), Some(Ok(plain)));
    let dry = Install { dry: true, ..plain };
    assert_eq!(install("install disk nvme0 --dry"), Some(Ok(dry)));
    for (flag, mode) in [
        ("--no-iommu", InstallMode::NoIommu),
        ("--unproven-tpm", InstallMode::UnprovenTpm),
    ] {
        let line = std::format!("install disk nvme0 {flag} --dry");
        let asked = Install {
            mode,
            dry: true,
            ..plain
        };
        assert_eq!(install(&line), Some(Ok(asked)));
    }
    for wrong in [
        "install disk nvme0 --no-iommu --unproven-tpm",
        "install disk nvme0 --unproven-tpm --unproven-tpm",
        "install",
        "install disk",
        "install nvme0",
        "install disk --dry",
        "install disk a b",
    ] {
        assert_eq!(install(wrong), Some(Err(Error::BadArguments)), "{wrong}");
    }
    assert_eq!(install("ls disk"), None);
}

#[test]
fn the_machine_check_asks_for_a_tpm_and_an_iommu_that_remaps_or_none_for_no_iommu() {
    assert!(checks_the_machine(" check  sys "));
    assert!(!checks_the_machine("check sys now"));
    let ready = "name=mem free=1\nname=machine tpm=yes iommu=yes remapping=yes\n";
    let (strict, no_iommu, unproven) = (
        InstallMode::Strict,
        InstallMode::NoIommu,
        InstallMode::UnprovenTpm,
    );
    assert_eq!(machine_problem(ready, strict), None);
    assert_eq!(machine_problem(ready, unproven), None);
    assert!(machine_problem(ready, no_iommu).is_some_and(|text| text.contains("has an IOMMU")));
    let none = "name=machine tpm=yes iommu=no remapping=no";
    assert_eq!(machine_problem(none, no_iommu), None);
    for mode in [strict, unproven] {
        assert!(machine_problem(none, mode).is_some_and(|text| text.contains("--no-iommu")));
    }
    let unmapped = "name=machine tpm=yes iommu=yes remapping=no";
    let no_tpm = "name=machine tpm=no iommu=yes remapping=yes";
    for mode in [strict, no_iommu, unproven] {
        assert!(machine_problem(unmapped, mode).is_some());
        assert!(machine_problem(no_tpm, mode).is_some_and(|text| text.contains("TPM")));
        assert!(machine_problem("name=machines tpm=yes", mode).is_some());
        assert!(machine_problem("", mode).is_some());
    }
}

#[test]
fn show_runs_the_filters_and_escapes_the_records() {
    let shown = |records: &str, line: &str| {
        let parsed = crate::grammar::Line::parse(line).unwrap();
        let mut out = String::new();
        super::show(
            records,
            parsed.filters.iter(),
            super::records::Form::of(parsed.options),
            &mut out,
        )
        .map(|()| out)
    };
    let dir =
        "name=a kind=file size=10\nname=b kind=dir size=0\nname=c\u{1b}[2J kind=file size=2\n";
    assert_eq!(
        shown(dir, "ls | where kind = file | pick name").unwrap(),
        "name\na\nc\\u{1b}[2J\n"
    );
    assert_eq!(shown(dir, "ls | count").unwrap(), "count=3\n");
    assert_eq!(
        shown(dir, "ls *.x --json | where kind = file | pick name").unwrap(),
        "[\n{\"name\":\"a\"},\n{\"name\":\"c\\u001b[2J\"}\n]\n"
    );
    let many = "name=a\n".repeat(super::MAX_RECORDS + 1);
    assert_eq!(shown(&many, "ls"), Err(Error::TooManyRecords));
}

#[test]
fn a_files_text_keeps_its_lines_but_not_its_control_characters() {
    let written = |text: &str| {
        let mut out = String::new();
        super::write_text(text, &mut out).unwrap();
        out
    };
    assert_eq!(written("hola\nadkos"), "hola\nadkos\n");
    assert_eq!(written("hola adkos"), "hola adkos\n");
    assert_eq!(written("a\rb\n\n"), "a\\u{d}b\n\n");
    assert_eq!(written("\u{1b}[2J\u{7}"), "\\u{1b}[2J\\u{7}\n");
    assert_eq!(written(""), "");
}

#[test]
fn a_name_is_one_line_whatever_it_holds() {
    let name = super::Escaped("/logs/a\nb\u{1b}[2J.log").to_string();
    assert_eq!(name, "/logs/a\\u{a}b\\u{1b}[2J.log");
}

#[test]
fn every_error_says_what_to_do_in_words() {
    let all = [
        Error::UnknownVerb,
        Error::BadArguments,
        Error::BadFilter,
        Error::TooManyRecords,
        Error::NoField,
        Error::ReadOnly,
        Error::Output,
    ];
    let texts: std::vec::Vec<String> = all.iter().map(ToString::to_string).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
    assert_eq!(texts[0], "no command starts with that word; type help");
}
