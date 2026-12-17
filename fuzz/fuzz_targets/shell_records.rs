//! A pipeline on its first line and records on the rest: the filters never
//! panic, keep only records they were given, and write each on one line,
//! or as JSON that parses to one object per record holding the fields
//! shown, each name once with its first value.
#![no_main]

use std::fmt;

use adkos_shell::grammar::{Line, Words};
use adkos_shell::records;
use libfuzzer_sys::fuzz_target;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

/// A JSON object's fields in the order written, duplicates kept.
struct Ordered(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(OrderedVisitor)
    }
}

struct OrderedVisitor;

impl<'de> Visitor<'de> for OrderedVisitor {
    type Value = Ordered;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object of strings")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Ordered, M::Error> {
        let mut fields = Vec::new();
        while let Some(field) = map.next_entry()? {
            fields.push(field);
        }
        Ok(Ordered(fields))
    }
}

/// The fields of `record` that `pick` shows, each name once with its first
/// value, in the order written.
fn shown(record: &str, pick: Option<Words<'_>>) -> Vec<(String, String)> {
    let all: Vec<(&str, &str)> = record.split(' ').filter_map(|pair| pair.split_once('=')).collect();
    let mut names: Vec<&str> = match pick {
        Some(words) => words.iter().collect(),
        None => all.iter().map(|&(name, _)| name).collect(),
    };
    let mut seen = Vec::new();
    names.retain(|name| !seen.contains(name) && {
        seen.push(*name);
        true
    });
    names
        .into_iter()
        .filter_map(|name| {
            let value = all.iter().find(|&&(each, _)| each == name)?.1;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect()
}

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
    if view.count {
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["count"].as_u64(), u64::try_from(view.len).ok());
        return;
    }
    let objects: Vec<Ordered> = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(objects.len(), view.len);
    for (object, record) in objects.iter().zip(&kept) {
        assert_eq!(object.0, shown(record, view.pick));
    }
});
