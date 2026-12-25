//! The records the shell lists, at [`MAX_RECORDS`], ten times it and a
//! million ([docs/limits.md](../../../docs/limits.md#services-shell-and-reports)):
//! up to the limit every record is shown; past it the command fails with
//! [`Error::TooManyRecords`] and the next one works.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "counts the test sets itself"
)]

use adkos_shell::grammar::Line;
use adkos_shell::{Error, MAX_RECORDS, system};

fn records(count: usize) -> String {
    let lines: Vec<String> = (0..count)
        .map(|id| format!("id={id} cpu={}\n", id % 7))
        .collect();
    lines.concat()
}

fn render(line: &str, records: &str) -> Result<String, Error> {
    let mut out = String::new();
    let line = Line::parse(line).map_err(|_| Error::Output)?;
    let Some(Ok(query)) = system::query(&line) else {
        return Err(Error::Output);
    };
    query.answer(records, &mut out)?;
    Ok(out)
}

#[test]
fn the_shell_lists_max_records_and_refuses_more() {
    let millions: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let all = records(MAX_RECORDS);
    let shown = render("ls proc", &all).unwrap();
    assert_eq!(shown.lines().count(), MAX_RECORDS + 1);
    let counted = render("ls proc | count", &all).unwrap();
    assert_eq!(counted, format!("count={MAX_RECORDS}\n"));
    for count in [MAX_RECORDS + 1, 10 * MAX_RECORDS, millions] {
        let listed = records(count);
        assert_eq!(
            render("ls proc", &listed),
            Err(Error::TooManyRecords),
            "{count}"
        );
        assert_eq!(
            render("ls proc | first 1", &listed),
            Err(Error::TooManyRecords),
            "{count}"
        );
    }
    assert_eq!(
        render("ls proc | first 1", &records(3)).unwrap(),
        "id  cpu\n0   0\n"
    );
}
