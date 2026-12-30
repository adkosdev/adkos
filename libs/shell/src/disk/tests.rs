extern crate std;

use std::string::{String, ToString};

use super::*;

fn asked(line: &str) -> Option<Result<Ask<'_>, Refused>> {
    ask(&Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}")))
}

#[test]
fn install_disk_takes_a_name_a_mode_and_dry() {
    let plain = Install {
        disk: "nvme0",
        dry: false,
        mode: InstallMode::Strict,
    };
    let dry = Install { dry: true, ..plain };
    let in_mode = |mode| Install { mode, ..plain };
    for (line, install) in [
        ("install disk nvme0", plain),
        ("install disk nvme0 --force", plain),
        ("install disk nvme0 --dry", dry),
        (
            "install disk nvme0 mode=no-iommu",
            in_mode(InstallMode::NoIommu),
        ),
        (
            "install disk nvme0 mode=unproven-tpm",
            in_mode(InstallMode::UnprovenTpm),
        ),
        (
            "install disk nvme0 mode=no-iommu --dry",
            Install {
                mode: InstallMode::NoIommu,
                ..dry
            },
        ),
    ] {
        assert_eq!(asked(line), Some(Ok(Ask::Install(install))), "{line}");
    }
}

#[test]
fn erase_disk_takes_a_name_and_dry() {
    for (line, dry) in [
        ("erase disk usb1", false),
        ("erase disk usb1 --force", false),
        ("erase disk usb1 --dry", true),
        ("erase disk usb1 --dry --force", true),
    ] {
        let erase = Erase { disk: "usb1", dry };
        assert_eq!(asked(line), Some(Ok(Ask::Erase(erase))), "{line}");
    }
}

#[test]
fn a_line_it_cannot_take_says_what_to_type() {
    for (line, refused) in [
        ("install disk", Refused::Install),
        ("install disk a b", Refused::Install),
        ("install disk a --json", Refused::Install),
        ("install disk a | count", Refused::Install),
        ("install disk a > b", Refused::Install),
        ("install disk a mode=strict", Refused::Mode),
        ("install disk a mode=no-iommu mode=no-iommu", Refused::Mode),
        ("install disk a size=1", Refused::Mode),
        ("erase disk", Refused::Erase),
        ("erase disk a b", Refused::Erase),
        ("erase disk a --json", Refused::Erase),
        ("erase disk a mode=no-iommu", Refused::Erase),
        ("erase disk a | count", Refused::Erase),
        ("erase disk a > b", Refused::Erase),
        ("check sys now", Refused::Check),
        ("check sys --dry", Refused::Check),
        ("check sys a=b", Refused::Check),
        ("check sys > a", Refused::Check),
    ] {
        assert_eq!(asked(line), Some(Err(refused)), "{line}");
    }
    assert!(Refused::Install.to_string().contains("ls disk shows"));
    assert!(Refused::Erase.to_string().starts_with("erase disk takes"));
    assert!(Refused::Mode.to_string().contains("mode=no-iommu"));
    assert!(Refused::Check.to_string().starts_with("check sys"));
}

#[test]
fn a_line_that_changes_the_disk_never_repeats_a_secret() {
    assert_eq!(change(" set  disk password "), Some(Ok(Ask::Password)));
    assert_eq!(change("new disk recovery"), Some(Ok(Ask::Recovery)));
    for line in [
        "set disk",
        "set disk recovery",
        "new disk recovery hunter2",
        "set disk hunter2",
        "set disk password hunter2",
        "set disk password --hunter2",
        "set disk password \"hunter2",
        "set disk hunter2=password",
        "new disk password",
    ] {
        let refused = change(line).unwrap().unwrap_err();
        assert_eq!(refused, Refused::Password, "{line}");
        assert!(!refused.to_string().contains("hunter2"));
        let mut shown = String::new();
        write_shown(line, &mut shown).unwrap();
        assert!(!shown.contains("hunter2"), "{line}");
    }
    for line in [
        "",
        "set",
        "ls disk",
        "set disks password",
        "set ./disk text=a",
    ] {
        assert_eq!(change(line), None, "{line}");
    }
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    assert_eq!(asked("  check  sys "), Some(Ok(Ask::Check)));
    for line in [
        "ls disk",
        "check disk nvme0",
        "install pkg nginx",
        "erase sys",
        "help disk",
        "hello",
    ] {
        assert_eq!(asked(line), None, "{line}");
    }
}

#[test]
fn what_a_disk_says_of_itself_cannot_forge_fields_or_records() {
    let mut records = String::new();
    disk_record(
        &mut records,
        ("sata0", 512),
        "A own=yes",
        false,
        "Some\nname=x\u{2028}\tDisk",
    )
    .unwrap();
    assert_eq!(
        records,
        "name=sata0 size=512 serial=A_own=yes own=no model=Some_name=x__Disk\n"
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
fn the_machine_check_asks_for_a_tpm_and_an_iommu_that_remaps_or_none_for_no_iommu() {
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
        assert!(machine_problem(none, mode).is_some_and(|text| text.contains("mode=no-iommu")));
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
fn a_table_shows_the_longest_model_whole() {
    let model = "M".repeat(40);
    let mut record = String::new();
    disk_record(&mut record, ("nvme0", 512), "", false, &model).unwrap();
    let mut shown = String::new();
    crate::show(
        &mut [record.trim_end()],
        core::iter::empty(),
        crate::records::Form::Table,
        &mut shown,
    )
    .unwrap();
    assert!(shown.contains(&model), "{shown}");
}
