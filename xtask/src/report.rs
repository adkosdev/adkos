//! `cargo xtask report <before> <after>`: compares the summaries of two test
//! mode reports, each a report saved from a stick or a serial console log.

use std::fs;

use adkos_report::{Change, Parsed};

use crate::Result;

/// Prints every key that differs between the reports at `before` and
/// `after`, and fails if any change is a regression.
pub fn compare(options: &[String]) -> Result {
    let [before, after] = options else {
        return Err("report takes two files: <before> <after>".into());
    };
    let (before, after) = (summary(before)?, summary(after)?);
    let (before, after) = (parsed(&before)?, parsed(&after)?);
    let changes = adkos_report::compare(&before, &after);
    for change in &changes {
        println!("{}", line(change));
    }
    let worse = changes.iter().filter(|change| change.is_worse()).count();
    println!("{} changes, {worse} worse", changes.len());
    if worse > 0 {
        return Err(format!("{worse} changes are worse").into());
    }
    Ok(())
}

/// The report text in the file at `path`: the file itself when it is a
/// report, or the summary a serial console log holds. Bytes that are not
/// UTF-8, which a serial console can carry, are read as `U+FFFD`.
fn summary(path: &str) -> Result<String> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let text = String::from_utf8_lossy(&bytes);
    if adkos_report::parse(&text).is_some() {
        return Ok(text.into_owned());
    }
    adkos_report::from_console(&text)
        .filter(|summary| adkos_report::parse(summary).is_some())
        .ok_or_else(|| format!("{path} is neither a report nor a log with one").into())
}

fn parsed(text: &str) -> Result<Parsed<'_>> {
    adkos_report::parse(text).ok_or_else(|| "a summary in an unknown format".into())
}

/// One change as `section.key: before -> after`, with `-` for a missing
/// value and `WORSE` after a regression.
fn line(change: &Change<'_>) -> String {
    let before = change.before.unwrap_or("-");
    let after = change.after.unwrap_or("-");
    let mark = if change.is_worse() { "  WORSE" } else { "" };
    format!(
        "{}.{}: {before} -> {after}{mark}",
        change.section, change.key
    )
}

#[cfg(test)]
mod tests {
    use super::summary;

    #[test]
    fn names_the_file_it_cannot_read_and_reads_a_log_with_other_bytes() {
        let missing = std::env::temp_dir().join("adkos-report-missing.txt");
        let error = summary(missing.to_str().unwrap()).unwrap_err().to_string();
        assert!(error.contains("adkos-report-missing.txt"), "{error}");
        let log = std::env::temp_dir().join(format!("adkos-report-{}.log", std::process::id()));
        let mut bytes = b"\xff\x1b[0m garbage\n".to_vec();
        bytes.extend_from_slice(
            b"p says --- adkos report begin ---\np says adkos-report-text 1\n\
              p says --- adkos report end ---\n",
        );
        std::fs::write(&log, bytes).unwrap();
        let read = summary(log.to_str().unwrap());
        std::fs::remove_file(&log).unwrap();
        assert_eq!(read.unwrap(), "adkos-report-text 1\n");
    }
}
