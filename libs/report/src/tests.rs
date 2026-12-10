use alloc::string::String;
use alloc::vec;

use super::*;

const LOG_TEXT: &str = "adkos: machine QEMU Standard PC\n\
    adkos: process 9 says adkos: board Forged\n\
    adkos: board Board 1.0\n\
    adkos: board Second\n\
    adkos: firmware clock 2026-12-09 18:10:48\n";

#[test]
fn takes_the_header_only_from_the_kernels_own_lines() {
    let header = header_from_log(LOG_TEXT.as_bytes());
    assert_eq!(
        header,
        vec![
            ("machine", String::from("QEMU Standard PC")),
            ("board", String::from("Board 1.0")),
            ("firmware-clock", String::from("2026-12-09 18:10:48")),
        ]
    );
}

#[test]
fn a_section_holds_only_the_keys_it_allows() {
    let mut summary = Summary::new();
    assert_eq!(summary.field("arch", "x86_64"), Err(Refused::OutOfOrder));
    summary.section(Section::Header).unwrap();
    assert_eq!(summary.field("serial", "1234"), Err(Refused::Key));
    assert_eq!(summary.field("mac", "00:11:22:33:44:55"), Err(Refused::Key));
    summary.field("arch", "x86_64").unwrap();
    summary.section(Section::Checks).unwrap();
    assert_eq!(summary.field("Bad Name", "ok"), Err(Refused::Key));
    assert_eq!(summary.field("", "ok"), Err(Refused::Key));
    summary.field("user-mode", "ok").unwrap();
    assert_eq!(summary.section(Section::Header), Err(Refused::OutOfOrder));
    assert_eq!(summary.section(Section::Checks), Err(Refused::OutOfOrder));
    summary.section(Section::Totals).unwrap();
    assert_eq!(summary.field("user-mode", "ok"), Err(Refused::Key));
    summary.field("failed", "0").unwrap();
}

#[test]
fn a_value_keeps_only_one_line_of_printable_ascii() {
    let mut summary = Summary::new();
    summary.section(Section::Header).unwrap();
    summary.field("board", " A\nboard=x\tñ ").unwrap();
    summary.field("cpu", &"x".repeat(MAX_VALUE + 10)).unwrap();
    let text = summary.text();
    assert!(text.contains("\nboard=A?board=x???\n"), "{text}");
    assert!(text.contains(&alloc::format!("\ncpu={}\n", "x".repeat(MAX_VALUE))));
    let cut_at_a_space = alloc::format!("{} y", "x".repeat(MAX_VALUE - 1));
    summary.field("machine", &cut_at_a_space).unwrap();
    let kept = alloc::format!("\nmachine={}\n", "x".repeat(MAX_VALUE - 1));
    assert!(summary.text().contains(&kept), "{}", summary.text());
}

#[test]
fn reads_back_what_it_wrote() {
    let mut summary = Summary::new();
    summary.section(Section::Header).unwrap();
    summary.field("commit", "577ade4c1a2b").unwrap();
    summary.field("machine", "QEMU = PC").unwrap();
    summary.section(Section::Checks).unwrap();
    summary.field("stress", "ok").unwrap();
    let text = alloc::format!("{}{LOG}\nadkos: hello\n", summary.text());
    let parsed = parse(&text).unwrap();
    assert_eq!(
        parsed.sections,
        vec![
            (
                "header",
                vec![("commit", "577ade4c1a2b"), ("machine", "QEMU = PC")]
            ),
            ("checks", vec![("stress", "ok")]),
        ]
    );
    assert_eq!(parsed.log, "adkos: hello\n");
}

#[test]
fn reads_a_summary_without_a_log_and_refuses_other_text() {
    let parsed = parse("adkos-report-text 1\n[checks]\nheap=ok\n").unwrap();
    assert_eq!(parsed.sections, vec![("checks", vec![("heap", "ok")])]);
    assert_eq!(parsed.log, "");
    let parsed = parse("adkos-report-text 1\n[log]\nadkos: hello\n").unwrap();
    assert_eq!(parsed.sections, vec![]);
    assert_eq!(parsed.log, "adkos: hello\n");
    assert_eq!(parse("adkos: machine QEMU\n"), None);
    assert_eq!(parse("adkos-report-text 2\n"), None);
}
