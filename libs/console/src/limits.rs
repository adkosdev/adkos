//! The console's limits at the limit, at ten times it and at absurd
//! values ([docs/limits.md](../../../docs/limits.md#services-shell-and-reports)):
//! the grid never grows past [`MAX_COLUMNS`] by [`MAX_ROWS`] nor draws
//! outside itself, an escape sequence keeps only [`MAX_VALUES`] numbers,
//! and an edited line stops at [`MAX_LINE`].

extern crate std;

use std::vec::Vec;

use super::{Cell, DEFAULT, Editor, Grid, MAX_COLUMNS, MAX_LINE, MAX_ROWS, MAX_VALUES, Screen};

/// A screen that only checks every draw lands inside the grid it serves.
struct Bounds {
    size: (usize, usize),
    last: Option<Cell>,
}

impl Screen for Bounds {
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        assert!(
            column < self.size.0 && row < self.size.1,
            "drew at {column}, {row}"
        );
        if !cursor {
            self.last = Some(cell);
        }
    }
}

fn screen(grid: &Grid) -> Bounds {
    Bounds {
        size: grid.size(),
        last: None,
    }
}

#[test]
fn the_grid_never_passes_max_columns_by_max_rows() {
    for (columns, rows) in [
        (MAX_COLUMNS, MAX_ROWS),
        (MAX_COLUMNS + 1, MAX_ROWS + 1),
        (10 * MAX_COLUMNS, 10 * MAX_ROWS),
        (usize::MAX, usize::MAX),
    ] {
        let grid = Grid::new(columns, rows);
        assert_eq!(grid.size(), (MAX_COLUMNS, MAX_ROWS), "{columns} {rows}");
    }
}

#[test]
fn a_million_bytes_and_moves_stay_inside_the_grid() {
    let millions: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
    for (columns, rows) in [(MAX_COLUMNS, MAX_ROWS), (usize::MAX, usize::MAX), (1, 1)] {
        let mut grid = Grid::new(columns, rows);
        let mut screen = screen(&grid);
        let text: Vec<u8> = b"x\xff\n\r\x08\x1b[65535C\x1b[65535D"
            .iter()
            .copied()
            .cycle()
            .take(millions)
            .collect();
        grid.write(&text, &mut screen);
        let far = std::format!(
            "\x1b[{}C\x1b[{}D",
            "9".repeat(millions),
            "9".repeat(millions)
        );
        grid.write(far.as_bytes(), &mut screen);
        grid.write(b"\x1b[2J\x1b[Hok", &mut screen);
        assert_eq!(screen.last.map(|cell| cell.glyph), Some(super::glyph('k')));
    }
}

#[test]
fn an_escape_sequence_keeps_only_max_values_numbers() {
    let millions: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let mut grid = Grid::new(80, 25);
    let mut screen = screen(&grid);
    let mut codes = std::vec!["0"; MAX_VALUES - 2];
    codes.extend(["31", "44"]);
    for dropped in [1, 10 * MAX_VALUES] {
        let all = [codes.as_slice(), &std::vec!["0"; dropped]].concat();
        grid.write(
            std::format!("\x1b[0m\x1b[{}mx", all.join(";")).as_bytes(),
            &mut screen,
        );
        assert_eq!(
            screen.last.map(|cell| (cell.ink, cell.paper)),
            Some((1, Some(4))),
            "{dropped}"
        );
    }
    let semicolons = ";".repeat(millions);
    grid.write(
        std::format!("\x1b[0m\x1b[32{semicolons}45mz").as_bytes(),
        &mut screen,
    );
    assert_eq!(
        screen.last.map(|cell| (cell.ink, cell.paper)),
        Some((DEFAULT, None))
    );
    grid.write(
        std::format!("\x1b[{}mw", "9".repeat(millions)).as_bytes(),
        &mut screen,
    );
    assert_eq!(screen.last.map(|cell| cell.glyph), Some(super::glyph('w')));
}

#[test]
fn an_edited_line_stops_at_max_line() {
    let millions: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let mut editor = Editor::new();
    let mut echo = |_: &[u8]| {};
    for _ in 0..MAX_LINE {
        assert!(!editor.key(b'a', &mut echo));
    }
    assert_eq!(editor.line().len(), MAX_LINE);
    let mut echoed = 0;
    for count in [1, 10 * MAX_LINE, millions] {
        for _ in 0..count {
            assert!(!editor.key(b'b', &mut |bytes: &[u8]| echoed += bytes.len()));
        }
        assert_eq!(editor.line(), &[b'a'; MAX_LINE][..], "{count}");
    }
    assert_eq!(echoed, 0);
    assert!(!editor.key(0x7f, &mut echo));
    assert_eq!(editor.line().len(), MAX_LINE - 1);
    assert!(editor.key(b'\n', &mut echo));
    editor.finish(true);
    assert!(editor.line().is_empty());
    assert!(!editor.key(b'c', &mut echo));
    assert_eq!(editor.line(), b"c");
}
