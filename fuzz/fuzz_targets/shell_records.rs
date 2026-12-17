//! A pipeline on its first line and records on the rest: the filters never
//! panic, keep only records they were given, and write each on one line,
//! or as JSON that parses, with one object of strings per record.
#![no_main]

use adkos_shell::{grammar::Line, records};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.lines();
    let Some(Ok(line)) = lines.next().map(Line::parse) else {
        return;
    };
    let given: Vec<&str> = lines.take(64).collect();
    let mut kept = given.clone();
    let Ok(view) = records::apply(&mut kept, line.filters.iter()) else {
        return;
    };
    assert!(view.len <= given.len());
    assert!(kept.iter().take(view.len).all(|record| given.contains(record)));
    let mut out = String::new();
    records::write(&kept, view, &mut out).expect("writing to a String");
    let records_written = if view.count { 1 } else { view.len };
    assert_eq!(out.matches('\n').count(), records_written);
    let mut json = String::new();
    records::write_as(records::Form::Json, &kept, view, &mut json).expect("writing to a String");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    if view.count {
        assert_eq!(parsed["count"].as_u64(), u64::try_from(view.len).ok());
    } else {
        let objects = parsed.as_array().expect("an array");
        assert_eq!(objects.len(), view.len);
        assert!(objects.iter().all(|object| {
            object
                .as_object()
                .is_some_and(|fields| fields.values().all(serde_json::Value::is_string))
        }));
    }
});
