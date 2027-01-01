use alloc::string::{String, ToString};
use alloc::{format, vec};
use core::fmt::Write as _;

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

#[test]
fn takes_the_last_summary_from_a_serial_log() {
    let log = "adkos: process 19 says --- adkos report begin ---\n\
        adkos: process 19 says adkos-report-text 1\n\
        adkos: process 19 says --- adkos report end ---\n\
        adkos: hello\n\
        adkos: process 19 says --- adkos report begin ---\n\
        adkos: process 19 says adkos-report-text 1\n\
        adkos: process 19 says [checks]\n\
        adkos: process 19 says heap=ok\n\
        adkos: process 19 says --- adkos report end ---\n";
    let text = from_console(log).unwrap();
    assert_eq!(text, "adkos-report-text 1\n[checks]\nheap=ok\n");
    assert_eq!(
        from_console("adkos: process 19 says --- adkos report begin ---\n"),
        None
    );
    assert_eq!(from_console("adkos: hello\n"), None);
}

#[test]
fn lists_what_changed_and_flags_what_got_worse() {
    let before = "adkos-report-text 1\n[header]\ncommit=aaa\n[checks]\nheap=ok\nstress=ok\n\
        [totals]\nfailed=0\ntime-ms=1000\n";
    let after = "adkos-report-text 1\n[header]\ncommit=bbb\n[checks]\nheap=failed\n\
        [totals]\nfailed=1\ntime-ms=1300\n[usb]\nports=8\n";
    let changes = compare(&parse(before).unwrap(), &parse(after).unwrap());
    let shown: Vec<(&str, Option<&str>, Option<&str>, bool)> = changes
        .iter()
        .map(|change| (change.key, change.before, change.after, change.is_worse()))
        .collect();
    assert_eq!(
        shown,
        vec![
            ("commit", Some("aaa"), Some("bbb"), false),
            ("heap", Some("ok"), Some("failed"), true),
            ("stress", Some("ok"), None, true),
            ("failed", Some("0"), Some("1"), true),
            ("time-ms", Some("1000"), Some("1300"), true),
            ("ports", None, Some("8"), false),
        ]
    );
}

#[test]
fn a_time_within_the_margin_or_a_fixed_check_is_not_worse() {
    let change = |section, key, before, after| Change {
        section,
        key,
        before: Some(before),
        after: Some(after),
    };
    assert!(!change("totals", "time-ms", "1000", "1250").is_worse());
    assert!(!change("checks", "heap", "failed", "ok").is_worse());
    assert!(!change("totals", "failed", "2", "1").is_worse());
    assert!(change("boots", "failed", "0", "1").is_worse());
    assert!(change("boots", "not-ready", "1", "2").is_worse());
    assert!(!change("boots", "not-ready", "2", "2").is_worse());
    assert!(!change("boots", "total-ready", "1", "9").is_worse());
    assert!(!change("header", "commit", "1", "999").is_worse());
}

#[test]
fn reads_only_the_lines_of_the_program_that_printed_the_marks() {
    let log = "adkos: process 19 says --- adkos report begin ---\n\
        adkos: process 19 says adkos-report-text 1\n\
        adkos: process 19 says [checks]\n\
        adkos: process 9 says heap=failed\n\
        adkos: process 9 says --- adkos report end ---\n\
        adkos: ports=8\n\
        adkos: process 19 says heap=ok\n\
        adkos: process 19 says --- adkos report end ---\n";
    assert_eq!(
        from_console(log).unwrap(),
        "adkos-report-text 1\n[checks]\nheap=ok\n"
    );
}

#[test]
fn pairs_a_repeated_key_with_the_same_repetition() {
    let before = parse("adkos-report-text 1\n[checks]\nheap=ok\n").unwrap();
    let after = parse("adkos-report-text 1\n[checks]\nheap=ok\nheap=failed\n").unwrap();
    let changes = compare(&before, &after);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].after, Some("failed"));
}

#[test]
fn a_time_too_large_to_scale_still_compares() {
    let change = Change {
        section: "totals",
        key: "time-ms",
        before: Some("200000000000000000"),
        after: Some("1000000000000000000"),
    };
    assert!(change.is_worse());
}

const DEVICES_LOG: &str = "adkos: records version=1\n\
    adkos: pci 00:08.1 1022:15db class=060400\n\
    adkos: pci 01:00.0 14a4:3500 class=010802\n\
    adkos: pci 02:00.0 10ec:c822 class=028000\n\
    adkos: pci 03:00.1 1022:15de class=040300\n\
    adkos: pci 03:00.3 1022:15e0 class=0c0330\n\
    adkos: pci 03:00.4 1022:15e1 class=0c0330\n\
    adkos: process 9 says adkos: pci 09:00.0 1234:5678 class=020000\n\
    adkos: driver nvme for 01:00.0 off\n\
    adkos: driver xhci for 03:00.3 process=17 isolated=no\n\
    adkos: dma only-in-test-mode=03:00.3\n\
    adkos: process 9 says adkos: driver net for 02:00.0 process=15 isolated=yes\n";

#[test]
fn lists_each_device_with_its_driver_isolation_and_dma() {
    let found = devices(DEVICES_LOG);
    let described: Vec<(&str, String)> = found
        .iter()
        .map(|device| (device.address, device.describe()))
        .collect();
    assert_eq!(
        described,
        vec![
            (
                "00:08.1",
                String::from("1022:15db class=0604 kind=bridge driver=none")
            ),
            (
                "01:00.0",
                String::from("14a4:3500 class=0108 kind=nvme driver=nvme off")
            ),
            (
                "02:00.0",
                String::from("10ec:c822 class=0280 kind=wireless driver=none")
            ),
            (
                "03:00.1",
                String::from("1022:15de class=0403 kind=hd-audio driver=none")
            ),
            (
                "03:00.3",
                String::from("1022:15e0 class=0c03 kind=usb driver=xhci isolated=no dma=test-only")
            ),
            (
                "03:00.4",
                String::from("1022:15e1 class=0c03 kind=usb driver=none")
            ),
        ]
    );
}

#[test]
fn says_what_the_base_offers_for_each_device_without_a_driver() {
    let missing: Vec<(&str, String)> = devices(DEVICES_LOG)
        .iter()
        .filter_map(|device| Some((device.address, device.missing()?)))
        .collect();
    assert_eq!(
        missing,
        vec![
            (
                "02:00.0",
                String::from("wireless: no open standard, needs a vendor or community capsule")
            ),
            (
                "03:00.1",
                String::from("hd-audio: open standard, base driver planned (roadmap item 20)")
            ),
            (
                "03:00.4",
                String::from("usb: a base driver serves its interface but was not started for it")
            ),
        ]
    );
}

#[test]
fn a_device_section_takes_only_pci_addresses() {
    for (key, allowed) in [
        ("03:00.3", true),
        ("ff:1f.7", true),
        ("03:00.30", false),
        ("3:00.3", false),
        ("03:0G.3", false),
        ("03:00:3", false),
        ("serial", false),
        ("", false),
    ] {
        assert_eq!(Section::Devices.allows(key), allowed, "{key}");
        assert_eq!(Section::Missing.allows(key), allowed, "{key}");
    }
}

#[test]
fn names_each_kind_and_its_support_by_its_pci_class_and_subclass() {
    for (class, name, support) in [
        (0x0101, "ide", Support::Legacy),
        (0x0104, "raid", Support::Capsule),
        (0x0106, "sata", Support::Capsule),
        (0x0107, "sas", Support::Capsule),
        (0x0108, "nvme", Support::Unknown),
        (0x0109, "ufs", Support::Capsule),
        (0x0200, "ethernet", Support::Capsule),
        (0x0280, "wireless", Support::Capsule),
        (0x0300, "display", Support::Framebuffer),
        (0x0302, "gpu", Support::Capsule),
        (0x0380, "gpu", Support::Capsule),
        (0x0401, "multimedia", Support::Capsule),
        (0x0480, "multimedia", Support::Capsule),
        (0x0403, "hd-audio", Support::Planned),
        (0x0500, "memory", Support::NotNeeded),
        (0x0604, "bridge", Support::NotNeeded),
        (0x0700, "platform", Support::NotNeeded),
        (0x0805, "sd-card", Support::Planned),
        (0x0806, "platform", Support::NotNeeded),
        (0x0b40, "coprocessor", Support::Capsule),
        (0x0c03, "usb", Support::Legacy),
        (0x0c05, "smbus", Support::NotNeeded),
        (0x0c0a, "other", Support::Unknown),
        (0x0d11, "bluetooth", Support::Capsule),
        (0x1000, "platform", Support::NotNeeded),
        (0x1180, "platform", Support::NotNeeded),
        (0x1300, "platform", Support::NotNeeded),
        (0x0000, "other", Support::Unknown),
    ] {
        assert_eq!(kind(class << 8), (name, support), "{class:04x}");
    }
}

#[test]
fn offers_a_base_driver_only_for_the_interface_it_speaks() {
    for (class, served) in [
        (0x0001_0600_u32, [0x01_u32].as_slice()),
        (0x0001_0800, &[0x02]),
        (0x000c_0300, &[0x30]),
    ] {
        for interface in 0..=0xff {
            assert_eq!(
                kind(class | interface).1 == Support::Base,
                served.contains(&interface),
                "{class:06x} {interface:02x}"
            );
        }
    }
    for (class, support) in [
        (0x0001_0600, Support::Capsule),
        (0x0001_0803, Support::Unknown),
        (0x0001_0901, Support::Planned),
        (0x0001_0902, Support::Unknown),
        (0x000c_0300, Support::Legacy),
        (0x000c_0310, Support::Legacy),
        (0x000c_0320, Support::Legacy),
        (0x000c_0340, Support::Planned),
        (0x000c_03fe, Support::NotNeeded),
        (0x000c_0380, Support::Unknown),
    ] {
        assert_eq!(kind(class).1, support, "{class:06x}");
    }
}

#[test]
fn tells_the_devices_of_a_hypervisor_by_their_ids() {
    let hypervisor = "hypervisor device, base driver planned (roadmap item 16)";
    let planned = "open standard, base driver planned (roadmap item 20)";
    let modern = "a base driver serves its modern virtio interface but was not started for it";
    let unknown = "class or interface unknown to the report";
    let capsule = "no open standard, needs a vendor or community capsule";
    for (all, class, missing) in [
        (
            "1af4:1000 1af4:1041",
            "020000",
            format!("ethernet: {modern}"),
        ),
        ("1af4:1001 1af4:1042", "010000", format!("other: {modern}")),
        (
            "1af4:1002 1af4:1005 1af4:1044 1af4:1045 1af4:1053 1af4:1057",
            "00ff00",
            format!("other: {hypervisor}"),
        ),
        ("1af4:1050", "038000", format!("gpu: {hypervisor}")),
        (
            "1af4:1003 1af4:1043 1af4:1052",
            "078000",
            format!("platform: {planned}"),
        ),
        (
            "1af4:1004 1af4:1048 1af4:105a",
            "010000",
            format!("other: {unknown} (010000)"),
        ),
        (
            "15ad:07b0 1d0f:0ec2 1d0f:1ec2 1d0f:ec20 1d0f:ec21 1414:00ba 1ae0:0042",
            "020000",
            format!("ethernet: {hypervisor}"),
        ),
        ("15ad:07c0", "010700", format!("sas: {hypervisor}")),
        (
            "8086:1452",
            "020001",
            format!("ethernet: {unknown} (020001)"),
        ),
        (
            "1af4:1080 8086:1000",
            "020000",
            format!("ethernet: {capsule}"),
        ),
    ] {
        for ids in all.split(' ') {
            let log = format!("adkos: pci 00:03.0 {ids} class={class}");
            let found: Vec<Option<String>> = devices(&log).iter().map(Device::missing).collect();
            assert_eq!(found, vec![Some(missing.clone())], "{ids}");
        }
    }
}

const USB_LOG: &str = "adkos: driver xhci for 03:00.3 process=17 isolated=yes\n\
    adkos: driver xhci for 03:00.4 process=26 isolated=no\n\
    adkos: process 17 says xhci ok ports=8 version=1.10 scratchpad=2 interrupts=yes\n\
    adkos: process 17 says xhci device port=3 speed=high id=0781:5581 class=00 interfaces=08.06.50\n\
    adkos: process 17 says xhci storage port=3 blocks=31260672 flush=refused first=MYLABEL1\n\
    adkos: process 17 says xhci device port=4 speed=full id=046d:c52b class=00 interfaces=03.01.01\n\
    adkos: process 17 says xhci keyboard port=4 slot=2\n\
    adkos: process 17 says xhci device port=5 speed=high id=05e3:0610 class=09 interfaces=09.00.01\n\
    adkos: process 17 says xhci hub port=5 ports=4\n\
    adkos: process 17 says xhci device port=5.2 speed=high id=1234:5678 class=e0 interfaces=e0.01.01\n\
    adkos: process 17 says xhci unused port=5.2\n\
    adkos: process 17 says xhci port=5.3 skipped at descriptors: TimedOut code=0\n\
    adkos: process 17 says xhci reports zone sectors=32768\n\
    adkos: process 26 says xhci iommu blocked-dma=yes evil=1\n\
    adkos: process 26 says xhci ok ports=2 version=1.10 scratchpad=0 interrupts=no\n\
    adkos: process 26 says xhci port=1 skipped at address: BadAddress code=4\n\
    adkos: process 26 says xhci found no reports zone\n\
    adkos: process 9 says xhci ok ports=99\n\
    adkos: process 27 says xhci device port=1 speed=low serial=SECRET\n";

#[test]
fn describes_each_usb_controller_and_device_from_its_drivers_lines_alone() {
    let fields = usb(USB_LOG);
    let shown: Vec<(&str, &str)> = fields
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        shown,
        vec![
            (
                "03:00.3",
                "ports=8 version=1.10 scratchpad=2 interrupts=yes reports-zone=yes"
            ),
            (
                "03:00.3/3",
                "speed=high id=0781:5581 class=00 interfaces=08.06.50 use=storage flush=refused"
            ),
            (
                "03:00.3/4",
                "speed=full id=046d:c52b class=00 interfaces=03.01.01 use=keyboard"
            ),
            (
                "03:00.3/5",
                "speed=high id=05e3:0610 class=09 interfaces=09.00.01 use=hub ports=4"
            ),
            (
                "03:00.3/5.2",
                "speed=high id=1234:5678 class=e0 interfaces=e0.01.01 use=none"
            ),
            ("03:00.3/5.3", "skipped at descriptors: TimedOut code=0"),
            (
                "03:00.4",
                "blocked-dma=yes ports=2 version=1.10 scratchpad=0 interrupts=no reports-zone=no"
            ),
            ("03:00.4/1", "skipped at address: BadAddress code=4"),
        ]
    );
    for (key, _) in &fields {
        assert!(Section::Usb.allows(key), "{key}");
    }
    assert!(!Section::Usb.allows("03:00.3/"));
    assert!(!Section::Usb.allows("03:00.3/1a"));
    assert!(!Section::Usb.allows("serial"));
}

#[test]
fn a_usb_device_keeps_why_it_was_skipped_before_its_interfaces() {
    let log = "adkos: driver xhci for 03:00.3 process=17 isolated=yes\n\
        adkos: process 17 says xhci device port=12.15.15.15.15.15 speed=full id=046d:c52b class=00 interfaces=03.01.01,03.01.02,03.00.00\n\
        adkos: process 17 says xhci port=12.15.15.15.15.15 skipped at keyboard: TimedOut code=0\n\
        adkos: process 17 says xhci port=12.15.15.15.15.15.15 skipped at hub port: NoMemory code=0\n";
    let fields = usb(log);
    let mut summary = Summary::new();
    summary.section(Section::Usb).unwrap();
    for (key, value) in &fields {
        assert_eq!(summary.field(key, value), Ok(()), "{key}");
    }
    let text = summary.text();
    assert_eq!(fields.len(), 2);
    assert!(
        text.contains(
            "\n03:00.3/12.15.15.15.15.15=skipped at keyboard: TimedOut code=0 speed=full"
        )
    );
    assert!(text.contains("\n03:00.3/12.15.15.15.15.15.15=skipped at hub port"));
    assert!(!Section::Usb.allows("03:00.3/255.15.15.15.15.15.150"));
}

#[test]
fn describes_the_screen_from_the_display_services_lines_alone() {
    let log = "adkos: process 9 says adkos: driver display process=9\n\
        adkos: driver display process=7\n\
        adkos: process 9 says display ok 9x9 rgb text=1x1 scale=9\n\
        adkos: process 7 says display ok 1920x1080 bgr text=187x46 scale=1 margin=24\n\
        adkos: process 7 says display timing paint-ms=20 redraw-ms=40 scroll-16-ms=160 x=1\n";
    let fields = display(log);
    let shown: Vec<(&str, &str)> = fields
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    assert_eq!(
        shown,
        vec![
            ("mode", "1920x1080"),
            ("format", "bgr"),
            ("text", "187x46"),
            ("scale", "1"),
            ("paint-ms", "20"),
            ("redraw-ms", "40"),
            ("scroll-16-ms", "160"),
        ]
    );
    assert!(display("adkos: process 7 says display ok 1x1 rgb\n").is_empty());
    assert!(fields.iter().all(|(key, _)| Section::Display.allows(key)));
    assert!(!Section::Display.allows("margin"));
}

/// The kernel's line for an AMD Ryzen 5 3500U on bare metal, with SVM
/// locked off by the firmware.
const ZEN_PLUS: &str = "adkos: processor x86_64 0=0x68747541,0x69746e65,0x444d4163 \
    1=0x810f81,0x42200000,0x0 7=0x20140ba1,0x4,0x0 80000001=0x4,0x100000,0x0 \
    80000007=0x100,0x0,0x0 8000000a=0x1,0x0,0x0 msr=0x8108109,0x1,0x0";

#[test]
fn decodes_an_amd_processor_from_the_kernels_line() {
    let log = format!("adkos: process 4 says {ZEN_PLUS}\nadkos: cpu AMD Ryzen\n{ZEN_PLUS}\n");
    assert_eq!(
        cpu(&log),
        vec![
            ("vendor", String::from("amd")),
            ("family", String::from("0x17")),
            ("model", String::from("0x18")),
            ("stepping", String::from("0x1")),
            ("microcode", String::from("0x8108109")),
            (
                "features",
                String::from("x2apic,invariant-tsc,aes-ni,sha,avx2")
            ),
            (
                "protections",
                String::from("nx,smep,smap,umip,rdrand,rdseed")
            ),
            ("virt", String::from("svm,npt,firmware-off")),
        ]
    );
}

#[test]
fn an_intel_processor_shows_ept_and_apic_virtualization() {
    let log = "adkos: processor x86_64 0=0x756e6547,0x49656e69,0x6c65746e \
        1=0xa06a4,0x20,0x0 msr=0x24,0x0,0x302";
    let fields = cpu(log);
    let value = |key| {
        fields
            .iter()
            .find(|(known, _)| *known == key)
            .unwrap()
            .1
            .as_str()
    };
    assert_eq!(
        [
            value("vendor"),
            value("family"),
            value("model"),
            value("virt")
        ],
        ["intel", "0x6", "0xaa", "vmx,ept,apicv"]
    );
}

#[test]
fn under_a_hypervisor_the_microcode_is_unknown() {
    let log = ZEN_PLUS.replace("msr=0x8108109,0x1,0x0", "msr=none");
    let fields = cpu(&log);
    assert!(fields.contains(&("microcode", String::from("unknown"))));
    assert!(fields.contains(&("virt", String::from("svm,npt"))));
}

#[test]
fn an_architecture_without_a_decoder_or_a_line_gives_every_key_as_unknown() {
    for log in [
        "adkos: processor riscv64 misa=0x1\n",
        "adkos: process 3 says adkos: processor x86_64 1=0xa06a4,0x0,0x0\n",
    ] {
        let fields = cpu(log);
        assert_eq!(fields.len(), CPU_KEYS.len());
        assert!(fields.iter().all(|(_, value)| value == "unknown"));
    }
}

#[test]
fn decodes_every_intel_feature_and_protection_and_firmware_off() {
    let log = "adkos: processor x86_64 0=0x756e6547,0x49656e69,0x6c65746e \
        1=0x906ea,0x42200020,0x0 7=0x201500a0,0x1028c,0x100000 \
        80000001=0x0,0x100000,0x0 80000007=0x100,0x0,0x0 8000000a=0x0,0x0,0x0 \
        msr=0xf4,0x1,0x0";
    let fields = cpu(log);
    for expected in [
        ("family", "0x6"),
        ("model", "0x9e"),
        ("stepping", "0xa"),
        ("microcode", "0xf4"),
        (
            "features",
            "x2apic,invariant-tsc,aes-ni,vaes,sha,avx2,avx512f,la57",
        ),
        (
            "protections",
            "nx,smep,smap,umip,pku,cet-ss,cet-ibt,rdrand,rdseed",
        ),
        ("virt", "vmx,firmware-off"),
    ] {
        assert!(fields.contains(&(expected.0, String::from(expected.1))));
    }
}

#[test]
fn adds_the_extended_family_only_to_family_15() {
    let hygon = "adkos: processor x86_64 0=0x6f677948,0x6e65476e,0x656e6975 1=0x900f02,0x0,0x0";
    let fields = cpu(hygon);
    assert!(fields.contains(&("vendor", String::from("hygon"))));
    assert!(fields.contains(&("family", String::from("0x18"))));
    let pentium = cpu("adkos: processor x86_64 1=0xff00543,0x0,0x0");
    assert!(pentium.contains(&("family", String::from("0x5"))));
    assert!(pentium.contains(&("model", String::from("0x4"))));
}

#[test]
fn times_the_boot_and_counts_the_memory_from_the_kernels_lines() {
    let log = "adkos: process 4 says adkos: memory usable=1 KiB above-4g=1 KiB\n\
        adkos: memory usable=8000 KiB above-4g=2000 KiB reclaimable=300 KiB regions=9\n\
        adkos: cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm timer=100 Hz input=1000 Hz\n\
        adkos: process 4 says adkos: tsc hz=1\n\
        adkos: tsc hz=2002000000 source=cpuid-15 reported=cpuid-15:2002000000 measured=loader:2000000000 difference-ppm=1000\n\
        adkos: process 4 says adkos: barrier cycles ibpb=1\n\
        adkos: barrier cycles ibpb=none verw=min:20,avg:22,p90:40,max:600,near:1/10,p99:40,slow:0.1% cr3=min:150,avg:160,p90:250,max:900,near:1/10,p99:250,slow:0.0% bhi=min:90,avg:95,p90:120,max:400,near:1/10,p99:120,slow:0.0%\n\
        adkos: process 4 says adkos: lock cycles user-mode calls=1 wait=1 hold=1\n\
        adkos: lock cycles user-mode calls=900 wait=min:30,avg:40,p90:90,max:900,near:1/10,p99:90,slow:2.0% hold=min:500,avg:700,p90:2000,max:9000,near:1/10,p99:2000,slow:1.5% allocations=min:2,avg:2,p90:2,max:3,near:10/10,p99:4,slow:0.0%\n\
        adkos: lock cycles stress calls=5000 wait=min:30,avg:300,p90:4000,max:20000,near:1/10,p99:4000,slow:12.0% hold=min:400,avg:650,p90:1800,max:7000,near:1/10,p99:1800,slow:0.9% allocations=none wake-here=none wake-elsewhere=min:9,avg:9,p90:9,max:9,near:1/1,p99:9,slow:0.0%\n\
        adkos: process 4 says adkos: loader to kernel ms=1\n\
        adkos: firmware ms=8200\nadkos: loader to kernel ms=300\nadkos: loader to hardware ms=700\nadkos: loader to drivers ms=2900\n\
        adkos: time threads ms=40\nadkos: time user-mode ms=120\nadkos: time drivers ms=900\n\
        adkos: process 4 says adkos: time stress ms=1\n\
        adkos: process 4 says adkos: memory free=1 KiB\n\
        adkos: memory free=6500 KiB before drivers\n";
    assert_eq!(
        timing(log),
        vec![
            ("clock", String::from("acpi-pm")),
            ("timer-hz", String::from("100")),
            ("tsc-hz", String::from("2002000000")),
            ("tsc-source", String::from("cpuid-15")),
            ("tsc-reported", String::from("cpuid-15:2002000000")),
            ("tsc-measured", String::from("loader:2000000000")),
            ("tsc-difference-ppm", String::from("1000")),
            ("firmware-ms", String::from("8200")),
            ("loader-to-kernel-ms", String::from("300")),
            ("loader-to-hardware-ms", String::from("700")),
            ("loader-to-drivers-ms", String::from("2900")),
            ("threads-ms", String::from("40")),
            ("user-mode-ms", String::from("120")),
            ("drivers-ms", String::from("900")),
            ("ibpb-cycles", String::from("none")),
            (
                "verw-cycles",
                String::from("min:20,avg:22,p90:40,max:600,near:1/10,p99:40,slow:0.1%")
            ),
            (
                "cr3-cycles",
                String::from("min:150,avg:160,p90:250,max:900,near:1/10,p99:250,slow:0.0%")
            ),
            (
                "bhi-cycles",
                String::from("min:90,avg:95,p90:120,max:400,near:1/10,p99:120,slow:0.0%")
            ),
            ("user-mode-calls", String::from("900")),
            (
                "user-mode-lock-wait",
                String::from("min:30,avg:40,p90:90,max:900,near:1/10,p99:90,slow:2.0%")
            ),
            (
                "user-mode-lock-hold",
                String::from("min:500,avg:700,p90:2000,max:9000,near:1/10,p99:2000,slow:1.5%")
            ),
            (
                "user-mode-allocations",
                String::from("min:2,avg:2,p90:2,max:3,near:10/10,p99:4,slow:0.0%")
            ),
            (
                "stress-lock-wait",
                String::from("min:30,avg:300,p90:4000,max:20000,near:1/10,p99:4000,slow:12.0%")
            ),
            (
                "stress-lock-hold",
                String::from("min:400,avg:650,p90:1800,max:7000,near:1/10,p99:1800,slow:0.9%")
            ),
            ("stress-allocations", String::from("none")),
            ("stress-wake-here", String::from("none")),
            (
                "stress-wake-elsewhere",
                String::from("min:9,avg:9,p90:9,max:9,near:1/1,p99:9,slow:0.0%")
            ),
        ]
    );
    assert_eq!(
        memory(log),
        vec![
            ("usable-kib", String::from("8000")),
            ("above-4g-kib", String::from("2000")),
            ("reclaimable-kib", String::from("300")),
            ("free-kib", String::from("6500")),
            ("base-used-kib", String::from("1500")),
        ]
    );
}

#[test]
fn reads_the_cost_of_a_dma_page_only_from_a_started_driver() {
    let started = "adkos: driver xhci for 00:04.0 process=10 isolated=yes\n\
        adkos: driver nvme for 00:05.0 process=11 isolated=yes\n";
    let others = "adkos: process 12 says nvme dma map-cycles=1,1,1,1,1,1,1,1,1,1\n\
        adkos: process 10 says nvme dma map-cycles=2,2,2,2,2,2,2,2,2,2\n\
        adkos: process 11 says nvme iommu map-cycles=3,3,3,3,3,3,3,3,3,3\n\
        adkos: process 11 says nvme dma map-cycles=4,4,4,4,4,4,4,4,4,much\n\
        adkos: process 11 says nvme dma map-cycles=4,4\n";
    let none = ("dma-map-cycles", String::from("none"));
    assert_eq!(dma_map(&format!("{started}{others}")), none);
    let said = "adkos: driver ahci for 00:06.0 process=13 isolated=yes\n\
        adkos: process 13 says ahci dma map-cycles=7,7,7,7,7,7,7,7,7,7\n\
        adkos: process 11 says nvme dma map-cycles=5,1,2,3,4,6,7,8,9,10\n";
    assert_eq!(
        dma_map(&format!("{started}{others}{said}")),
        (
            "dma-map-cycles",
            String::from("min:1,avg:5,p90:9,max:10,near:2/10,p99:9,slow:0.0%")
        )
    );
}

#[test]
fn reads_round_trip_times_only_from_pings_and_pongs_processes() {
    let log = "adkos: process 9 says ping rtt-ns=min:1,avg:1,p90:1,max:1,near:1/10,p99:1,slow:0.0% entries=9.00\n\
        adkos: process 9 says pong entries=9.00\n\
        adkos: process 5 says ping rtt-ns=min:800,avg:950,p90:1500,max:4000,near:1/10,p99:1500,slow:0.3% entries=2.00 busy-rtt-ns=min:900,avg:990,p90:1600,max:2000,near:2/10,p99:1600,slow:0.0%\n\
        adkos: process 6 says pong entries=2.01\n";
    assert_eq!(
        round_trips(log),
        [
            (
                "ipc-rtt-ns",
                String::from("min:800,avg:950,p90:1500,max:4000,near:1/10,p99:1500,slow:0.3%")
            ),
            (
                "ipc-busy-rtt-ns",
                String::from("min:900,avg:990,p90:1600,max:2000,near:2/10,p99:1600,slow:0.0%")
            ),
            ("ipc-ping-entries", String::from("2.00")),
            ("ipc-pong-entries", String::from("2.01")),
        ]
    );
    assert!(
        round_trips("adkos: process 9 says adkos: process 5 says ping rtt-ns=min:1\n").is_empty()
    );
}

#[test]
fn only_the_wake_checks_sleeper_says_how_late_it_woke() {
    let said = "stress wakes tries=298 slowest-ns=41000000 late-ns=min:1,avg:2\n";
    assert_eq!(
        wakes(&format!("adkos: process 20 says {said}")),
        [
            ("busy-wake-ns", String::from("min:1,avg:2")),
            ("busy-wake-slowest-ns", String::from("41000000")),
            ("busy-wake-tries", String::from("298")),
        ]
    );
    assert!(wakes(&format!("adkos: process 21 says {said}")).is_empty());
}

#[test]
fn leaves_out_what_the_kernel_did_not_log() {
    assert!(timing("").is_empty());
    let log = "adkos: memory usable=8000 KiB above-4g=0 KiB reclaimable=0 KiB regions=1\n";
    assert_eq!(
        memory(log),
        vec![
            ("usable-kib", String::from("8000")),
            ("above-4g-kib", String::from("0")),
            ("reclaimable-kib", String::from("0")),
        ]
    );
}

#[test]
fn more_memory_used_by_the_base_is_worse() {
    let report =
        |used: &str| format!("{FIRST_LINE}\n[memory]\nbase-used-kib={used}\nusable-kib={used}\n");
    let (before, after) = (report("1000"), report("1300"));
    let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
    let worse: Vec<&str> = changes
        .iter()
        .filter(|change| change.is_worse())
        .map(|change| change.key)
        .collect();
    assert_eq!(worse, ["base-used-kib"]);
}

#[test]
fn tells_where_the_tpm_is_as_far_as_it_can() {
    let intel = Some("INTC");
    for vendor in [None, Some("IFX"), intel] {
        assert_eq!(tpm_place("fifo", vendor), Some("chip"));
        assert_eq!(tpm_place("crb-acpi", vendor), Some("processor"));
        assert_eq!(tpm_place("none", vendor), None);
    }
    assert_eq!(tpm_place("crb", intel), Some("processor, by its vendor"));
    assert_eq!(tpm_place("crb", Some("IFX")), Some("chip or processor"));
    assert_eq!(tpm_place("crb", None), Some("chip or processor"));
}

#[test]
fn tells_how_the_memory_corrects_errors() {
    let log = "adkos: process 4 says adkos: ecc array=none modules=9 wider=9\n\
        adkos: ecc array=multi-bit modules=2 wider=1\n";
    let expected = [("ecc", "multi-bit"), ("ecc-modules", "1/2")];
    let expected = expected.map(|(key, value)| (key, String::from(value)));
    assert_eq!(memory(log), expected);
    let untold = [("ecc", String::from("untold"))];
    assert_eq!(memory("adkos: ecc array=untold\n"), untold);
    assert_eq!(memory("adkos: idle\n"), []);
}

#[test]
fn names_the_tpm_interface_the_kernel_kept() {
    let log = "adkos: records version=1\n\
        adkos: tpm interface=crb control=0xfed40040\n\
        adkos: process 3 says adkos: tpm interface=fifo\n\
        adkos: tpm interface=none refused=registers\n";
    assert_eq!(tpm_interface(log).as_deref(), Some("none"));
    assert_eq!(tpm_interface("adkos: idle\n"), None);
    let unversioned = log.replace("adkos: records version=1\n", "");
    assert_eq!(tpm_interface(&unversioned), None);
    assert_eq!(tpm_interface(&log.replace("=none", "=nfc")), None);
}

const FIT: &str = "adkos: records version=1\n\
    adkos: protections nx=on smep=on\n\
    adkos: tpm interface=crb control=0xfed40040\n\
    adkos: iommu units=1 active=yes blocking=1 pre-boot=no translating=1\n\
    adkos: interrupt remapping=yes\n";

/// The verdict's keys and values for `log`, each value checked to fit.
fn verdict_of(log: &str, started: Option<bool>) -> Vec<(&'static str, String)> {
    proven_verdict_of(log, started, true)
}

/// As [`verdict_of`], with whether the TPM is `proven` genuine.
fn proven_verdict_of(
    log: &str,
    started: Option<bool>,
    proven: bool,
) -> Vec<(&'static str, String)> {
    let fields = verdict(log, started, proven);
    assert!(fields.iter().all(|(_, value)| value.len() <= MAX_VALUE));
    fields
}

fn keys(fields: &[(&'static str, String)]) -> Vec<&'static str> {
    fields.iter().map(|field| field.0).collect()
}

#[test]
fn a_machine_with_every_minimum_fits_strict_and_not_no_iommu() {
    let fields = verdict_of(FIT, Some(true));
    assert_eq!(
        fields,
        [
            ("strict", String::from("yes")),
            ("no-iommu", String::from("no")),
            ("unproven-tpm", String::from("yes"))
        ]
    );
}

#[test]
fn a_machine_without_an_iommu_fits_only_no_iommu_and_is_told_how_to_fix_it() {
    let log = FIT
        .replace("units=1 active=yes", "units=0 active=no")
        .replace("remapping=yes", "remapping=no");
    let fields = verdict_of(&log, Some(true));
    assert_eq!(
        keys(&fields),
        ["strict", "no-iommu", "unproven-tpm", "iommu"]
    );
    assert_eq!(fields[0].1, "no");
    assert_eq!(fields[1].1, "yes");
    assert!(fields[3].1.contains("no-iommu mode"));
}

#[test]
fn an_iommu_that_did_not_start_or_remap_fits_no_install_mode() {
    let stopped = FIT.replace("active=yes", "active=no");
    let unremapped = FIT.replace("remapping=yes", "remapping=no");
    for (log, key) in [(stopped, "iommu"), (unremapped, "interrupt-remapping")] {
        let fields = verdict_of(&log, Some(true));
        assert_eq!(keys(&fields), ["strict", "no-iommu", "unproven-tpm", key]);
        assert!(fields.iter().take(3).all(|field| field.1 == "no"));
        assert!(!fields[3].1.contains("no-iommu"));
    }
}

#[test]
fn the_verdict_names_misses_and_refused_devices_only_when_the_iommu_misses_none() {
    use crate::verdict::{Miss, Verdict, decide};
    let device = "adkos: dma only-in-test-mode=03:00.3\n";
    let no_iommu = FIT.replace("units=1", "units=0");
    let refused = format!("{FIT}{device}");
    let unremapped = format!("{}{device}", FIT.replace("remapping=yes", "remapping=no"));
    for (log, started, strict, no_iommu, unproven_tpm, misses, dma_refused) in [
        (FIT, Some(true), true, false, true, vec![], vec![]),
        (
            no_iommu.as_str(),
            Some(true),
            false,
            true,
            false,
            vec![Miss::NoIommu],
            vec![],
        ),
        (
            refused.as_str(),
            Some(true),
            true,
            false,
            true,
            vec![],
            vec!["03:00.3"],
        ),
        (
            unremapped.as_str(),
            None,
            false,
            false,
            false,
            vec![Miss::NoRemapping, Miss::TpmSilent],
            vec![],
        ),
    ] {
        let verdict = decide(log, started, true);
        let devices: Vec<String> = verdict
            .dma_refused
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(devices, dma_refused);
        let expected = Verdict {
            strict,
            no_iommu,
            unproven_tpm,
            misses,
            dma_refused: verdict.dma_refused.clone(),
        };
        assert_eq!(verdict, expected);
    }
}

#[test]
fn an_unproven_tpm_fails_strict_only() {
    let no_iommu = FIT
        .replace("units=1 active=yes", "units=0 active=no")
        .replace("remapping=yes", "remapping=no");
    for (log, keys_of, fits) in [
        (
            FIT,
            vec!["strict", "no-iommu", "unproven-tpm", "tpm"],
            ["no", "no", "yes"],
        ),
        (
            no_iommu.as_str(),
            vec!["strict", "no-iommu", "unproven-tpm", "iommu", "tpm"],
            ["no", "yes", "no"],
        ),
    ] {
        let fields = proven_verdict_of(log, Some(true), false);
        assert_eq!(keys(&fields), keys_of);
        let answers: Vec<&str> = fields
            .iter()
            .take(3)
            .map(|field| field.1.as_str())
            .collect();
        assert_eq!(answers, fits);
        assert!(fields.iter().any(|(_, fix)| fix.contains("ek-chain")));
    }
}

#[test]
fn a_missing_silent_or_unstarted_tpm_fits_no_install_mode() {
    let no_tpm = FIT.replace("interface=crb", "interface=none");
    let unknown = FIT.replace("interface=crb", "interface=nfc");
    for (log, started, fix) in [
        (no_tpm.as_str(), Some(true), "turn on the TPM 2.0"),
        (unknown.as_str(), Some(true), "turn on the TPM 2.0"),
        (FIT, Some(false), "did not start"),
        (FIT, None, "did not answer"),
    ] {
        let fields = verdict_of(log, started);
        assert_eq!(keys(&fields), ["strict", "no-iommu", "unproven-tpm", "tpm"]);
        assert_eq!((fields[0].1.as_str(), fields[1].1.as_str()), ("no", "no"));
        assert!(fields[3].1.contains(fix));
    }
}

#[test]
fn devices_only_test_mode_gave_dma_are_named_without_changing_the_install_modes() {
    let log = format!(
        "{FIT}adkos: dma only-in-test-mode=03:00.3\n\
        adkos: process 9 says adkos: dma only-in-test-mode=00:01.0\n\
        adkos: dma only-in-test-mode=03:00.4\n"
    );
    let fields = verdict_of(&log, Some(true));
    assert_eq!(
        keys(&fields),
        ["strict", "no-iommu", "unproven-tpm", "dma-refused"]
    );
    assert_eq!(fields[0].1, "yes");
    assert!(
        fields[3]
            .1
            .starts_with("03:00.3,03:00.4: DMA only in test mode")
    );
}

#[test]
fn devices_newly_left_without_dma_are_worse() {
    let report = |extra: &str| format!("{FIRST_LINE}\n[verdict]\nstrict=yes\n{extra}");
    let (before, after) = (report(""), report("dma-refused=03:00.3: why\n"));
    let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
    assert!(changes.iter().all(Change::is_worse));
    let changes = compare(&parse(&after).unwrap(), &parse(&before).unwrap());
    assert!(!changes.iter().any(Change::is_worse));
}

#[test]
fn a_long_list_of_devices_without_dma_is_counted_to_fit() {
    let mut log = String::from(FIT);
    for device in 0..20 {
        writeln!(log, "adkos: dma only-in-test-mode=00:{device:02x}.0").unwrap();
    }
    let fields = verdict_of(&log, Some(true));
    assert!(
        fields[3]
            .1
            .contains("00:00.0,00:01.0,00:02.0 and 17 more: ")
    );
}

#[test]
fn a_malformed_device_is_no_record() {
    let too_long = "f".repeat(200);
    for device in [
        too_long.as_str(),
        "0:0.0",
        "+f:00.0",
        "AB:00.0",
        "00:20.0",
        "00:00.8",
        "00:00",
    ] {
        let log = format!("{FIT}adkos: dma only-in-test-mode={device}\n");
        let fields = verdict_of(&log, Some(true));
        assert!(!keys(&fields).contains(&"dma-refused"), "{device}");
    }
}

#[test]
fn a_log_without_current_records_meets_no_minimum() {
    for version in ["", "adkos: records version=2\n"] {
        let log = FIT.replace("adkos: records version=1\n", version);
        let fields = verdict_of(&log, Some(true));
        assert_eq!((fields[0].1.as_str(), fields[1].1.as_str()), ("no", "no"));
        assert_eq!(fields[3].0, "iommu");
        assert!(keys(&fields).contains(&"tpm"));
    }
}

#[test]
fn each_record_reads_back_what_it_wrote() {
    use crate::records::{
        DmaOnlyInTestMode, Function, Iommu, Record, Remapping, Tpm, TpmInterface, Version,
    };
    let iommu = Iommu {
        units: 3,
        active: true,
        blocking: 2,
        pre_boot: false,
        translating: 1,
    };
    let device = Function {
        bus: 0xab,
        device: 0x1f,
        function: 7,
    };
    assert_eq!(Iommu::read(&iommu.to_string()), Some(iommu));
    for on in [false, true] {
        assert_eq!(
            Remapping::read(&Remapping { on }.to_string()),
            Some(Remapping { on })
        );
    }
    let dma = DmaOnlyInTestMode { device };
    assert_eq!(DmaOnlyInTestMode::read(&dma.to_string()), Some(dma));
    assert_eq!(Version::read(&Version.to_string()), Some(Version));
    for interface in TpmInterface::ALL {
        let tpm = Tpm { interface };
        assert_eq!(Tpm::read(&format!("{tpm} control=0x1")), Some(tpm));
    }
    assert_eq!(Iommu::read(&Remapping { on: true }.to_string()), None);
}

#[test]
fn devices_without_dma_are_not_named_when_the_iommu_misses_a_minimum() {
    let log = format!(
        "{}adkos: dma only-in-test-mode=03:00.3\n",
        FIT.replace("units=1 active=yes", "units=0 active=no")
    );
    let fields = verdict_of(&log, Some(true));
    assert!(!keys(&fields).contains(&"dma-refused"));
}

#[test]
fn the_tpm_section_says_at_which_step_an_unreachable_tpm_failed() {
    let mut summary = Summary::new();
    summary.section(Section::Tpm).unwrap();
    summary.field("interface", "crb").unwrap();
    summary.field("unreachable", "not ready").unwrap();
    summary.field("replay", "unchecked").unwrap();
    let parsed = parse(summary.text()).unwrap();
    assert_eq!(
        parsed.sections,
        vec![(
            "tpm",
            vec![
                ("interface", "crb"),
                ("unreachable", "not ready"),
                ("replay", "unchecked")
            ]
        )]
    );
}

#[test]
fn the_verdict_reads_only_the_kernels_own_lines() {
    let forged = "adkos: records version=1\n\
        adkos: process 9 says adkos: iommu units=0 active=yes blocking=0 pre-boot=no translating=0\n\
        adkos: process 9 says adkos: interrupt remapping=yes\n\
        adkos: process 9 says adkos: tpm interface=crb\n";
    let fields = verdict_of(forged, Some(true));
    assert_eq!(
        keys(&fields),
        ["strict", "no-iommu", "unproven-tpm", "iommu", "tpm"]
    );
    assert_eq!((fields[0].1.as_str(), fields[1].1.as_str()), ("no", "no"));
}

#[test]
fn an_install_mode_the_verdict_no_longer_allows_is_worse() {
    let report = |strict: &str| format!("{FIRST_LINE}\n[verdict]\nstrict={strict}\n");
    let (before, after) = (report("yes"), report("no"));
    let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
    assert!(changes.iter().all(Change::is_worse));
    let changes = compare(&parse(&after).unwrap(), &parse(&before).unwrap());
    assert!(!changes.iter().any(Change::is_worse));
}

#[test]
fn proofs_say_what_an_attack_showed_and_what_was_only_read() {
    let log = format!(
        "adkos: check page-tables ok\nadkos: check user-mode ok processes=7 aslr=yes\n{USB_LOG}"
    );
    let tpm = [("replay", String::from("matches"))];
    let fields = proofs(&log, &tpm, ["back", "right", "held", "blocked"]);
    assert_eq!(keys(&fields), PROOF_KEYS);
    assert!(fields[0].1.starts_with("attack: "));
    assert_eq!(fields[1].1, "attack: blocked for xhci 1/2");
    assert!(fields[2].1.starts_with("computed: "));
    assert_eq!(fields[3], ("interrupts", String::from("blocked")));
    assert!(fields[4].1.starts_with("read: "));
    assert_eq!(fields[5], ("restart", String::from("back")));
    assert_eq!(fields[6], ("crypto", String::from("right")));
    assert_eq!(fields[7], ("handles", String::from("held")));
    assert!(fields.iter().all(|(_, value)| value.len() <= MAX_VALUE));
}

#[test]
fn the_cpu_proof_fails_when_a_protection_is_lost_and_counts_each_ibpb() {
    use crate::records::{Record, Switches};
    let seen = |cleared, registers| Switches {
        cpus: 4,
        count: 900,
        cleared,
        registers,
    };
    let proof = |record: Switches| {
        assert_eq!(Switches::read(&record.to_string()), Some(record));
        let log = alloc::format!("adkos: records version=1\n{record}\n");
        let fields = proofs(&log, &[], ["", "", "", ""]);
        let cpu = fields.into_iter().find(|(key, _)| *key == "cpu").unwrap().1;
        assert!(cpu.len() <= MAX_VALUE, "{cpu}");
        cpu
    };
    let good = proof(seen(Some(900), Some(true)));
    let expected =
        "read: registers kept on 4 CPUs, IBPB after 900 of 900 switches, leaks not tested";
    assert_eq!(good, expected);
    let failed = [seen(Some(900), Some(false)), seen(None, Some(false))];
    for record in failed {
        assert!(proof(record).starts_with("failed: "), "{record}");
    }
    assert!(proof(seen(None, None)).contains("CPU without IBPB"));
    let none = Switches {
        count: 0,
        ..seen(Some(0), Some(true))
    };
    let as_set = "read: protections as the kernel set them, leaks not tested";
    assert_eq!(proof(none), as_set);
    assert_eq!(
        Switches::read("adkos: switches cpus=1 count=2 cleared=2"),
        None
    );
}

#[test]
fn a_forged_interrupt_counts_only_when_its_own_driver_says_it_was_blocked() {
    let said = |process, seen| {
        alloc::format!("adkos: process {process} says xhci iommu blocked-interrupt={seen}\n")
    };
    let proof = |after: &str| interrupts(after, "17");
    assert!(proof(&said(17, "yes")).unwrap().starts_with("attack: "));
    assert_eq!(proof(&said(17, "untested")), Some(NOT_FORGED));
    for unseen in ["no", "elsewhere", "yes?"] {
        assert!(proof(&said(17, unseen)).unwrap().starts_with("untested: "));
    }
    let elsewhere = proof(&said(17, "elsewhere")).unwrap();
    assert!(elsewhere.ends_with("another address was logged as blocked"));
    assert_eq!(proof(&said(26, "yes")), None);
    assert_eq!(
        proof("adkos: process 17 says xhci iommu blocked-dma=yes\n"),
        None
    );
    for seen in ["yes", "no", "elsewhere", "untested"] {
        assert!(proof(&said(17, seen)).unwrap().len() <= MAX_VALUE);
    }
}

#[test]
fn interrupts_count_as_remapped_only_when_the_kernel_said_so() {
    let log = |on| alloc::format!("adkos: records version=1\nadkos: interrupt remapping={on}\n");
    assert!(remaps_interrupts(&log("yes")));
    assert!(!remaps_interrupts(&log("no")) && !remaps_interrupts(""));
}

#[test]
fn proofs_never_claim_what_did_not_happen() {
    let forged = "adkos: process 9 says adkos: check page-tables ok\n\
        adkos: check user-mode ok\n\
        adkos: process 9 says xhci iommu blocked-dma=yes\n";
    let fields = proofs(forged, &[("replay", String::from("differs"))], [""; 4]);
    assert!(fields[0].1.starts_with("untested: "));
    assert!(fields[1].1.starts_with("untested: "));
    assert_eq!(fields[2].1, "untested: replay=differs");
    assert_eq!(proofs("", &[], [""; 4])[2].1, "untested: no TPM answered");
    let no_log = [("event-log", String::from("no"))];
    assert_eq!(proofs("", &no_log, [""; 4])[2].1, "untested: event-log=no");
}

#[test]
fn the_dma_proof_counts_each_kind_of_driver_that_tries_and_names_those_that_showed_nothing() {
    let log = format!(
        "{USB_LOG}adkos: driver nvme for 00:04.0 process=9 isolated=yes\n\
        adkos: driver nvme for 00:05.0 process=10 isolated=yes\n\
        adkos: driver net for 00:03.0 process=15 isolated=yes\n\
        adkos: driver ahci for 00:1f.2 off\n\
        adkos: process 9 says nvme iommu blocked-dma=yes\n\
        adkos: process 10 says nvme iommu blocked-dma=untested\n\
        adkos: process 15 says xhci iommu blocked-dma=yes\n\
        adkos: process 15 says net blocked-dma=yes\n"
    );
    assert_eq!(
        proofs(&log, &[], [""; 4])[1].1,
        "attack: blocked for xhci 1/2 nvme 1/2"
    );
    let failed = format!(
        "{USB_LOG}adkos: process 17 says xhci iommu blocked-dma=no\n\
        adkos: driver nvme for 00:04.0 process=9 isolated=yes\n\
        adkos: process 9 says nvme iommu blocked-dma=no\n"
    );
    assert_eq!(
        proofs(&failed, &[], [""; 4])[1].1,
        "attack: blocked for xhci 1/2, not shown for nvme"
    );
    let forged = "adkos: driver Nvme for 00:04.0 process=9\n\
        adkos: driver nvme for 4 process=9\n\
        adkos: process 9 says Nvme iommu blocked-dma=yes\n\
        adkos: process 9 says nvme iommu blocked-dma=yes\n";
    assert!(proofs(forged, &[], [""; 4])[1].1.starts_with("untested: "));
}

#[test]
fn a_proof_that_became_untested_is_worse() {
    let report = |dma: &str| format!("{FIRST_LINE}\n[proofs]\ndma={dma}\n");
    let (before, after) = (report("attack: blocked"), report("untested: none"));
    let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
    assert!(changes.iter().all(Change::is_worse));
    let changes = compare(&parse(&after).unwrap(), &parse(&before).unwrap());
    assert!(!changes.iter().any(Change::is_worse));
}

/// The log from the moment `xhci`, process 26, is told to crash.
const CRASH_LOG: &str = "adkos: process 26 killed page-fault address=0x0 stack=0x70\n\
    adkos: process 26 restarted 1 of 3\n\
    adkos: process 26 says xhci ok ports=2 version=1.10 scratchpad=0 interrupts=no\n\
    adkos: process 26 says xhci reports zone sectors=32768\n";

#[test]
fn a_crashed_driver_counts_only_once_it_is_back_with_its_stick_and_alone() {
    let proven = crash(CRASH_LOG, "26", 1, true);
    assert!(proven.starts_with("attack: "));
    assert!(crash("", "26", 1, true).starts_with("untested: "));
    assert!(crash(CRASH_LOG, "17", 1, true).starts_with("untested: "));
    assert!(crash(CRASH_LOG, "2", 1, true).starts_with("untested: "));
    assert!(crash(CRASH_LOG, "26", 1, false).starts_with("failed: "));
    let gone = CRASH_LOG.replace("restarted 1 of 3", "says restarted 1 of 3");
    assert!(crash(&gone, "26", 1, true).starts_with("failed: "));
    let other = format!("{CRASH_LOG}adkos: process 8 killed page-fault address=0x0 stack=0x70\n");
    assert!(crash(&other, "26", 1, true).starts_with("failed: another"));
    let twice = format!("{CRASH_LOG}{CRASH_LOG}");
    assert!(crash(&twice, "26", 1, true).starts_with("failed: xhci crashed again"));
    for harmless in [
        "adkos: process 11 exited code=0",
        "adkos: process 8 says adkos: process 9 killed page-fault",
    ] {
        let log = format!("{CRASH_LOG}{harmless}\n");
        assert_eq!(crash(&log, "26", 1, true), proven);
    }
    for value in [
        &proven[..],
        CRASH_FOLLOWS,
        NOT_CRASHED,
        NOT_SAVED,
        LOG_FULL,
        SERVICE_LOST,
    ] {
        assert!(value.len() <= MAX_VALUE, "{value}");
    }
}

#[test]
fn a_driver_is_back_only_when_it_tells_of_its_zone_after_the_restart() {
    assert!(came_back(CRASH_LOG, "26", 1));
    assert!(!came_back(CRASH_LOG, "6", 1));
    let no_stick = CRASH_LOG.replace("reports zone sectors=32768", "found no reports zone");
    assert!(came_back(&no_stick, "26", 1));
    let outcome = crash(&no_stick, "26", 1, false);
    assert_eq!(
        outcome,
        "failed: xhci came back from a crash without its stick"
    );
    let served_before = "adkos: process 26 says xhci reports zone sectors=32768\n\
        adkos: process 26 restarted 1 of 3\n";
    assert!(!came_back(served_before, "26", 1));
}

#[test]
fn a_driver_crashed_over_and_over_must_come_back_from_every_crash() {
    let ten = CRASH_LOG.repeat(10);
    let proven = crash(&ten, "26", 10, true);
    assert!(proven.starts_with("attack: xhci crashed and came back 10 times"));
    assert!(proven.len() <= MAX_VALUE, "{proven}");
    assert!(came_back(&ten, "26", 10) && !came_back(&ten, "26", 11));
    let last_gone = format!(
        "{}{}",
        CRASH_LOG.repeat(9),
        CRASH_LOG.lines().next().unwrap()
    );
    assert!(!came_back(&last_gone, "26", 10));
    assert_eq!(
        crash(&last_gone, "26", 10, false),
        "failed: xhci did not come back from a crash"
    );
    assert!(crash(&ten, "26", 9, true).starts_with("failed: xhci crashed again"));
}

#[test]
fn only_a_driver_whose_stray_dma_was_blocked_is_crashed() {
    assert_eq!(crashable(USB_LOG, 0), None);
    assert_eq!(crashable(USB_LOG, 1), Some("26"));
    assert_eq!(crashable(USB_LOG, 2), None);
    let crashed = format!("{USB_LOG}adkos: process 26 restarted 1 of 3\n");
    assert_eq!(crashable(&crashed, 1), None);
    let elsewhere = USB_LOG.replace("blocked-dma=yes", "blocked-dma=elsewhere");
    assert_eq!(crashable(&elsewhere, 1), None);
}

#[test]
fn a_guarantee_that_newly_failed_is_worse() {
    let report = |restart: &str| format!("{FIRST_LINE}\n[proofs]\nrestart={restart}\n");
    let worse = |before: &str, after: &str| {
        let (before, after) = (report(before), report(after));
        let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
        changes.iter().any(Change::is_worse)
    };
    assert!(worse("attack: back", "failed: gone"));
    assert!(worse("untested: none", "failed: gone"));
    assert!(!worse("failed: gone", "failed: without its stick"));
    assert!(!worse("failed: gone", "untested: none"));
    assert!(!worse("failed: gone", "attack: back"));
}

#[test]
fn only_an_install_mode_that_was_allowed_can_be_lost() {
    let report = |verdict: &str| format!("{FIRST_LINE}\n[verdict]\n{verdict}\n");
    let worse = |before: &str, after: &str| {
        let (before, after) = (report(before), report(after));
        let changes = compare(&parse(&before).unwrap(), &parse(&after).unwrap());
        changes.iter().any(Change::is_worse)
    };
    assert!(worse("strict=yes", "strict=no"));
    assert!(!worse("strict=no", "strict=yes"));
    assert!(!worse("no-iommu=no", "strict=no"));
    assert!(!worse("strict=yes", "no-iommu=yes"));
}

#[test]
fn only_the_kernels_last_tpm_line_says_that_the_firmware_lists_none() {
    let none = "adkos: tpm interface=none table=no";
    assert!(lists_no_tpm(&format!("adkos: idle\n{none}\nadkos: idle\n")));
    assert!(!lists_no_tpm(&format!(
        "{none}\nadkos: tpm interface=fifo control=0x1\n"
    )));
    assert!(!lists_no_tpm(
        "adkos: tpm interface=none table=unreadable\n"
    ));
    assert!(!lists_no_tpm(&format!("adkos: process 9 says {none}\n")));
    assert!(!lists_no_tpm(""));
}
