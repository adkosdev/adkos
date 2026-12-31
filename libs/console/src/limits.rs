//! The console's limits at the limit, at ten times it and at absurd
//! values ([docs/limits.md](../../../docs/limits.md#services-shell-and-reports)):
//! the grid never grows past [`MAX_COLUMNS`] by [`MAX_ROWS`] nor draws
//! outside itself, an escape sequence keeps only [`MAX_VALUES`] numbers,
//! an edited line stops at [`MAX_LINE`], and the keys typed ahead at
//! [`MAX_AHEAD`].

extern crate std;

use std::vec::Vec;

use zeroize::Zeroize;

use super::{
    Ahead, Cell, DEFAULT, Editor, Grid, MAX_AHEAD, MAX_COLUMNS, MAX_LINE, MAX_ROWS, MAX_VALUES,
    Missed, Screen,
};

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
    assert_eq!((editor.line().len(), editor.missed()), (MAX_LINE, None));
    let mut echoed = 0;
    for count in [1, 10 * MAX_LINE, millions] {
        for _ in 0..count {
            assert!(!editor.key(b'b', &mut |bytes: &[u8]| echoed += bytes.len()));
        }
        assert_eq!(editor.line(), &[b'a'; MAX_LINE][..], "{count}");
        assert_eq!(editor.missed(), Some(Missed::End));
    }
    assert_eq!(echoed, 0);
    assert!(!editor.key(0x7f, &mut echo));
    assert_eq!(editor.line().len(), MAX_LINE - 1);
    assert_eq!(editor.missed(), Some(Missed::End));
    assert!(editor.key(b'\n', &mut echo));
    editor.finish(true);
    assert!(editor.line().is_empty());
    assert!(!editor.key(b'c', &mut echo));
    assert_eq!((editor.line(), editor.missed()), (&b"c"[..], None));
}

/// A letter of several bytes that does not fit whole is not cut.
#[test]
fn a_letter_past_max_line_is_left_out_whole() {
    let mut editor = Editor::new();
    let mut echo = |_: &[u8]| {};
    let typed = std::format!("a{}", "ñ".repeat(MAX_LINE / 2));
    for key in typed.bytes() {
        assert!(!editor.key(key, &mut echo));
    }
    let held = &typed.as_bytes()[..MAX_LINE - 1];
    assert_eq!((editor.line(), editor.missed()), (held, Some(Missed::End)));
    assert!(!editor.key(b'b', &mut echo));
    assert_eq!(editor.line().len(), MAX_LINE);
}

/// The keys read from `ahead` until `later`, those typed once the program
/// ended, runs out.
fn read(ahead: &mut Ahead, later: &[u8]) -> Vec<u8> {
    let mut later = later.iter().copied();
    core::iter::from_fn(|| ahead.next_key(|| later.next().ok_or(())).ok())
        .take(3 * MAX_AHEAD)
        .collect()
}

/// Whether a line was lost, when the last one lost ended.
fn lost(ahead: &mut Ahead) -> bool {
    ahead.lost(|| Err(()))
}

fn keep(ahead: &mut Ahead, keys: &[u8]) {
    assert!(!keys.iter().any(|&key| ahead.stops(key)));
}

#[test]
fn keys_typed_ahead_stop_at_max_ahead() {
    let millions: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let mut ahead = Ahead::new();
    let mut full = std::vec![b'a'; MAX_AHEAD];
    full[MAX_AHEAD - 1] = b'\n';
    keep(&mut ahead, &full);
    assert_eq!(read(&mut ahead, b"ls"), [&full[..], b"ls"].concat());
    assert!(!lost(&mut ahead));
    for count in [MAX_AHEAD, 10 * MAX_AHEAD, millions] {
        let long = std::vec![b'x'; count];
        keep(&mut ahead, b"one\n");
        keep(&mut ahead, &long);
        keep(&mut ahead, b"\ntwo\n");
        assert!(!lost(&mut ahead), "{count}: a line is still kept");
        assert_eq!(read(&mut ahead, b""), b"one\n", "{count}");
        assert!(lost(&mut ahead) && !lost(&mut ahead), "{count}");
        keep(&mut ahead, b"three\n");
        assert_eq!(read(&mut ahead, b"ls\n"), b"three\nls\n", "{count}");
        assert!(!lost(&mut ahead), "{count}");
    }
    for (dropped, later) in [
        (&b"r"[..], &b"est of it\nls\n"[..]),
        (b"rest", b" of it\nls\n"),
        (b"rest\ntw", b"o\nls\n"),
    ] {
        keep(&mut ahead, &full);
        keep(&mut ahead, dropped);
        assert_eq!(read(&mut ahead, b""), full);
        let mut later = later.iter().copied();
        assert!(ahead.lost(|| later.next().ok_or(())));
        assert!(later.eq(*b"ls\n"), "the line that comes next is whole");
        keep(&mut ahead, b"ls\n");
        assert_eq!(read(&mut ahead, b""), b"ls\n");
    }
    keep(&mut ahead, &full);
    keep(&mut ahead, b"\n");
    assert_eq!(read(&mut ahead, b""), full);
    assert!(lost(&mut ahead));
    keep(&mut ahead, &[b'x'; MAX_AHEAD + 1]);
    ahead.zeroize();
    assert!(!lost(&mut ahead));
    assert_eq!(read(&mut ahead, b"ls"), b"ls");
}
