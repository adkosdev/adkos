//! A pipeline on its first line and records on the rest: the filters never
//! panic, keep only records they were given, and write each on one line,
//! or as JSON that parses to one object per record holding the fields
//! shown, each name once with its first value.
#![no_main]

use std::iter::Peekable;
use std::str::Chars;

use adkos_shell::grammar::{Line, Words};
use adkos_shell::records::{self, Row};
use libfuzzer_sys::fuzz_target;

/// The fields of each object in `json`, a JSON array of objects of
/// strings, in the order written with duplicates kept; `None` when `json`
/// is anything else. Strict to RFC 8259 for that subset: no stray
/// whitespace but the newlines the shell writes, every control character
/// escaped, `\u` with four hex digits, surrogates only in pairs.
fn objects(json: &str) -> Option<Vec<Vec<(String, String)>>> {
    let mut chars = json.chars().peekable();
    expect(&mut chars, '[')?;
    let mut all = Vec::new();
    if chars.peek() == Some(&'\n') {
        loop {
            expect(&mut chars, '\n')?;
            all.push(object(&mut chars)?);
            if chars.peek() != Some(&',') {
                break;
            }
            expect(&mut chars, ',')?;
        }
        expect(&mut chars, '\n')?;
    }
    expect(&mut chars, ']')?;
    expect(&mut chars, '\n')?;
    chars.next().is_none().then_some(all)
}

fn object(chars: &mut Peekable<Chars<'_>>) -> Option<Vec<(String, String)>> {
    expect(chars, '{')?;
    let mut fields = Vec::new();
    while chars.peek() != Some(&'}') {
        if !fields.is_empty() {
            expect(chars, ',')?;
        }
        let name = string(chars)?;
        expect(chars, ':')?;
        fields.push((name, string(chars)?));
    }
    expect(chars, '}')?;
    Some(fields)
}

fn string(chars: &mut Peekable<Chars<'_>>) -> Option<String> {
    expect(chars, '"')?;
    let mut text = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(text),
            '\\' => text.push(match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                'u' => escaped(chars)?,
                _ => return None,
            }),
            control if u32::from(control) < 0x20 => return None,
            other => text.push(other),
        }
    }
}

/// The character whose escape follows `\u`: one UTF-16 unit, or, outside the
/// Basic Multilingual Plane, a surrogate pair written as two escapes.
fn escaped(chars: &mut Peekable<Chars<'_>>) -> Option<char> {
    let first = unit(chars)?;
    if !(0xd800..0xdc00).contains(&first) {
        return char::from_u32(first.into());
    }
    expect(chars, '\\')?;
    expect(chars, 'u')?;
    char::decode_utf16([first, unit(chars)?]).next()?.ok()
}

fn unit(chars: &mut Peekable<Chars<'_>>) -> Option<u16> {
    let hex: String = chars.by_ref().take(4).collect();
    let valid = hex.len() == 4 && hex.chars().all(|c| c.is_ascii_hexdigit());
    u16::from_str_radix(&hex, 16).ok().filter(|_| valid)
}

fn expect(chars: &mut Peekable<Chars<'_>>, wanted: char) -> Option<()> {
    (chars.next()? == wanted).then_some(())
}

/// The fields of `record` that `pick` shows, each name once with its first
/// value, in the order written.
fn shown(record: &str, pick: Option<Words<'_>>) -> Vec<(String, String)> {
    let all: Vec<(&str, &str)> = record
        .split(' ')
        .filter_map(|pair| pair.split_once('='))
        .collect();
    let mut names: Vec<&str> = match pick {
        Some(words) => words.iter().collect(),
        None => all.iter().map(|&(name, _)| name).collect(),
    };
    let mut seen = Vec::new();
    names.retain(|name| {
        !seen.contains(name) && {
            seen.push(*name);
            true
        }
    });
    names
        .into_iter()
        .filter_map(|name| {
            let value = all.iter().find(|&&(each, _)| each == name)?.1;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Lists files of these names, and asserts that a name neither spreads over
/// two columns nor looks the same as another that fits.
fn names_stay_in_their_column(names: &[&str]) {
    let row = |name: &&str| {
        Row(vec![
            ("name", (*name).to_owned()),
            ("kind", "file".to_owned()),
        ])
    };
    let mut rows: Vec<Row> = names.iter().map(row).collect();
    let view = records::apply(&mut rows, []).expect("no filters");
    let mut table = String::new();
    records::write_as(records::Form::Table, &rows, view, &mut table).expect("writing to a String");
    let mut seen = std::collections::HashMap::new();
    for (line, name) in table.lines().skip(1).zip(names) {
        let cell = line
            .strip_suffix("file")
            .expect("every row ends with its kind")
            .trim_end();
        assert!(!cell.contains("  "), "{name:?} fakes a column: {line:?}");
        if !cell.ends_with('~') && !name.contains('\\') {
            assert_eq!(seen.insert(cell.to_owned(), name).unwrap_or(name), name);
        }
    }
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
    names_stay_in_their_column(&given);
    let mut kept = given.clone();
    let Ok(view) = records::apply(&mut kept, line.filters.iter()) else {
        return;
    };
    assert!(view.len <= given.len());
    assert!(
        kept.iter()
            .take(view.len)
            .all(|record| given.contains(record))
    );
    let mut table = String::new();
    records::write_as(records::Form::Table, &kept, view, &mut table).expect("writing to a String");
    assert!(
        table.chars().all(|c| c == '\n' || !records::is_hidden(c)),
        "{table:?}"
    );
    let widest = records::table::MAX_COLUMNS * (records::table::MAX_WIDTH + 2)
        + 2 * records::table::MAX_LAST;
    assert!(
        table.lines().all(|row| row.chars().count() <= widest),
        "{table:?}"
    );
    assert!(table.lines().all(|row| !row.ends_with(' ')), "{table:?}");
    if !view.count && !table.starts_with('(') && !table.is_empty() {
        let rows = table.lines().filter(|row| !row.starts_with("(more fields"));
        assert_eq!(rows.count(), view.len + 1, "{table:?}");
    }
    let mut json = String::new();
    records::write_as(records::Form::Json, &kept, view, &mut json).expect("writing to a String");
    if view.count {
        assert_eq!(json, format!("{{\"count\":{}}}\n", view.len));
        return;
    }
    let objects = objects(&json).unwrap_or_else(|| panic!("not the JSON promised: {json:?}"));
    assert_eq!(objects.len(), view.len);
    for (object, record) in objects.iter().zip(&kept) {
        assert_eq!(object, &shown(record, view.pick));
    }
});
