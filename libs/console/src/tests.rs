extern crate std;

use std::vec::Vec;

use super::{
    Ahead, BACKGROUND, BootLog, Cell, DEFAULT, Grid, HEIGHT, LEVELS, MARGIN, PALETTE, STOP, Screen,
    WIDTH, coverage, font, glyph, mix, printable,
};

/// A screen of characters and colors, with the cursor's place.
struct Cells {
    rows: Vec<Vec<Cell>>,
    cursor: Option<(usize, usize)>,
}

impl Cells {
    fn new(columns: usize, rows: usize) -> Self {
        Self {
            rows: std::vec![std::vec![Cell::blank(); columns]; rows],
            cursor: None,
        }
    }

    fn text(&self) -> Vec<std::string::String> {
        self.rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| font::GLYPHS[usize::from(cell.glyph)].0)
                    .collect()
            })
            .collect()
    }
}

impl Screen for Cells {
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        self.rows[row][column] = cell;
        if cursor {
            self.cursor = Some((column, row));
        } else if self.cursor == Some((column, row)) {
            self.cursor = None;
        }
    }
}

#[test]
fn glyphs_cover_their_characters_and_scale() {
    let ink = |character, scale| {
        let pixels = (0..HEIGHT * scale).flat_map(move |y| (0..WIDTH * scale).map(move |x| (x, y)));
        pixels
            .map(|(x, y)| u32::from(coverage(glyph(character), scale, x, y)))
            .sum::<u32>()
    };
    assert_eq!(ink(' ', 1), 0);
    assert_eq!(glyph('\u{7}'), glyph('?'));
    assert_eq!(glyph('\u{1f600}'), glyph('?'));
    assert_ne!(glyph('A'), glyph('B'));
    assert_ne!(glyph('ñ'), glyph('?'));
    assert_eq!(ink('A', 2), 4 * ink('A', 1));
    let full = (0..HEIGHT).all(|y| coverage(glyph('│'), 1, WIDTH / 2 - 1, y) == LEVELS);
    assert!(full, "the vertical line joins the cells above and below");
    assert!(font::GLYPHS.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

#[test]
fn text_wraps_and_scrolls() {
    let mut grid = Grid::new(4, 2);
    let mut cells = Cells::new(4, 2);
    grid.write(b"abcdef\n", &mut cells);
    assert_eq!(cells.text(), ["ef  ", "    "]);
    grid.write(b"gh\nij", &mut cells);
    assert_eq!(cells.text(), ["gh  ", "ij  "]);
    assert_eq!(cells.cursor, Some((2, 1)));
    assert_eq!(Grid::new(0, 1000).size(), (1, super::MAX_ROWS));
}

#[test]
fn colors_follow_the_codes_and_reset() {
    let mut grid = Grid::new(8, 1);
    let mut cells = Cells::new(8, 1);
    grid.write(
        b"\x1b[31ma\x1b[1;93mb\x1b[0mc\x1b[35md\x1b[39me\x1b[38mf",
        &mut cells,
    );
    let colors: Vec<u8> = cells.rows[0][..6].iter().map(|cell| cell.ink).collect();
    assert_eq!(colors, [1, 11, DEFAULT, 5, DEFAULT, DEFAULT]);
}

#[test]
fn the_cursor_edits_a_line_across_rows() {
    let mut grid = Grid::new(4, 3);
    let mut cells = Cells::new(4, 3);
    grid.write(b"> abcde", &mut cells);
    assert_eq!(cells.cursor, Some((3, 1)));
    grid.write(b"\x1b[3DX\x08\x08\x1b[K", &mut cells);
    assert_eq!(cells.text(), ["> a ", "Xde ", "    "]);
    assert_eq!(cells.cursor, Some((3, 0)));
    grid.write(b"\x08\x08\x08\x08\x1b[9C", &mut cells);
    assert_eq!(cells.cursor, Some((1, 2)));
    grid.write(b"\x1b[99C", &mut cells);
    assert_eq!(cells.cursor, Some((3, 2)));
}

#[test]
fn clear_blanks_every_cell_and_keeps_the_cursor_home() {
    let mut grid = Grid::new(3, 2);
    let mut cells = Cells::new(3, 2);
    grid.write(b"abc\nde\x1b[2J\x1b[H", &mut cells);
    assert_eq!(cells.text(), ["   ", "   "]);
    assert_eq!(cells.cursor, Some((0, 0)));
    for row in 0..2 {
        assert_eq!(grid.glyphs[row][..3], [glyph(' '); 3]);
        assert_eq!(grid.inks[row][..3], [DEFAULT; 3]);
        assert_eq!(grid.papers[row][..3], [super::NO_PAPER; 3]);
    }
}

#[test]
fn unknown_and_broken_sequences_draw_nothing() {
    let mut grid = Grid::new(6, 1);
    let mut cells = Cells::new(6, 1);
    grid.write(
        b"\x1bXa\x1b[?25hb\x1b[99999999999999mc\x1b[1;2;3;4;5;6md",
        &mut cells,
    );
    assert_eq!(cells.text(), ["abcd  "]);
    assert_eq!(grid.ink, DEFAULT);
}

#[test]
fn values_past_the_limit_are_dropped_not_merged() {
    let mut grid = Grid::new(4, 1);
    let mut cells = Cells::new(4, 1);
    grid.write(b"\x1b[1;1;1;3;2ma\rb", &mut cells);
    assert_eq!(cells.text(), ["b   "]);
    assert_eq!(cells.rows[0][0].ink, DEFAULT);
}

/// Types `keys` into `editor` and draws its echo on a grid after `> `.
fn type_keys(editor: &mut super::Editor, keys: &[u8], columns: usize) -> (Cells, bool) {
    let mut grid = Grid::new(columns, 3);
    let mut cells = Cells::new(columns, 3);
    grid.write(b"> ", &mut cells);
    let mut done = false;
    for &key in keys {
        let mut echo = Vec::new();
        done = editor.key(key, &mut |bytes| echo.extend_from_slice(bytes));
        grid.write(&echo, &mut cells);
    }
    (cells, done)
}

#[test]
fn the_editor_inserts_deletes_and_moves() {
    let mut editor = super::Editor::new();
    let keys = b"lz\x08s /pro\x1b[D\x1b[D\x1b[Dx\x1b[3~\x1b[F\x08c\x1b[Hl\x7f\x1bO";
    let (cells, done) = type_keys(&mut editor, keys, 8);
    assert!(!done);
    assert_eq!(editor.line(), b"ls /xrc");
    assert_eq!(cells.text(), ["> ls /xr", "c       ", "        "]);
    assert_eq!(cells.cursor, Some((2, 0)));
}

#[test]
fn enter_ends_the_line_past_its_end() {
    let mut editor = super::Editor::new();
    let (cells, done) = type_keys(&mut editor, b"abc\x1b[D\x1b[D\r", 8);
    assert!(done);
    assert_eq!(editor.line(), b"abc");
    assert_eq!(cells.text(), ["> abc   ", "        ", "        "]);
    assert_eq!(cells.cursor, Some((0, 1)));
}

#[test]
fn arrows_recall_the_history() {
    let mut editor = super::Editor::new();
    for line in [&b"first\n"[..], b"second\n", b"second\n", b"\n"] {
        type_keys(&mut editor, line, 20);
        editor.finish(true);
    }
    type_keys(&mut editor, b"hidden\n", 20);
    editor.finish(false);
    let (cells, _) = type_keys(&mut editor, b"\x1b[A\x1b[A\x1b[A\x1b[B", 20);
    assert_eq!(editor.line(), b"second");
    assert_eq!(cells.text()[0], "> second            ");
    editor.finish(false);
    let (cells, _) = type_keys(&mut editor, b"\x1b[A\x1b[A\x1b[B\x1b[B", 20);
    assert_eq!(editor.line(), b"");
    assert_eq!(cells.text()[0], ">                   ");
    assert_eq!(cells.cursor, Some((2, 0)));
}

#[test]
fn the_editor_keeps_a_bounded_line_and_history() {
    let mut editor = super::Editor::new();
    for number in 0..super::HISTORY + 5 {
        let line = std::format!("line {number}\n");
        type_keys(&mut editor, line.as_bytes(), 40);
        editor.finish(true);
    }
    let up = b"\x1b[A".repeat(super::HISTORY + 3);
    type_keys(&mut editor, &up, 40);
    assert_eq!(editor.line(), b"line 5");
    editor.finish(false);
    let long = std::vec![b'x'; super::MAX_LINE + 10];
    type_keys(&mut editor, &long, 40);
    assert_eq!(editor.line().len(), super::MAX_LINE);
}

/// Whether `editor` holds `secret` anywhere, past the end of its lines too.
fn holds(editor: &super::Editor, secret: &[u8]) -> bool {
    editor
        .held()
        .any(|bytes| bytes.windows(secret.len()).any(|window| window == secret))
}

#[test]
fn a_line_left_out_of_the_history_leaves_nothing_behind() {
    let mut editor = super::Editor::new();
    type_keys(&mut editor, b"CANARY-SECRET\n", 40);
    editor.finish(false);
    type_keys(&mut editor, b"ls\n", 40);
    editor.finish(true);
    assert!(!holds(&editor, b"SECRET"));
}

#[test]
fn deleted_keys_leave_nothing_past_the_line() {
    let mut editor = super::Editor::new();
    type_keys(&mut editor, b"SECRET\x08\x08\x08\x1b[H\x1b[3~\x1b[3~", 40);
    assert_eq!(editor.line(), b"C");
    assert!(!holds(&editor, b"SE"));
    assert!(!holds(&editor, b"RET"));
    assert_eq!(
        editor
            .held()
            .next()
            .map(|bytes| bytes[1..].iter().all(|&byte| byte == 0)),
        Some(true)
    );
}

#[test]
fn other_sequences_are_ignored_whole() {
    let mut editor = super::Editor::new();
    type_keys(&mut editor, b"ab\x1b[1;5Cc\x1bOD\x1b[12~d\x1b[B", 20);
    assert_eq!(editor.line(), b"abdc");
}

#[test]
fn a_line_tells_of_text_it_does_not_have_until_it_is_replaced() {
    use super::Missed::Character;
    let mut editor = super::Editor::new();
    type_keys(&mut editor, b"ls\n", 20);
    editor.finish(true);
    for (typed, line, missed) in [
        ("rm caf\x1b[1;5C\x01\x7f\x1b\x7f", &b"rm ca"[..], None),
        ("rm caf\u{e9}", "rm caf\u{e9}".as_bytes(), None),
        ("rm cafe\u{301}", b"rm cafe", Some(Character)),
        ("rm \u{65e5}a", b"rm a", Some(Character)),
        ("rm a\u{a0}\u{ad}", b"rm a", Some(Character)),
        ("\t\x7f\x7frm", b"rm", Some(Character)),
        ("rm a\tb", b"rm ab", Some(Character)),
        ("rm a\x1b1", b"rm a", Some(Character)),
        ("rm a\x1b[é", b"rm a", Some(Character)),
        ("rm a\x1b\x1b[Db", b"rm ba", None),
        ("rm\x1b[H\x7f\x1b[D\x1b[F\x1b[Ca", b"rma", None),
        ("\t\x1b[A", b"ls", None),
        ("\t\x1b[A\x1b[B\t", b"", Some(Character)),
    ] {
        type_keys(&mut editor, typed.as_bytes(), 20);
        assert_eq!((editor.line(), editor.missed()), (line, missed), "{typed}");
        editor.finish(false);
        assert_eq!(editor.missed(), None, "{typed}");
    }
}

/// The first byte of a letter whose others do not come is lost, and what
/// comes in their place is not.
#[test]
fn a_letter_cut_short_is_missed() {
    for (typed, line) in [
        (&b"a\xc3b"[..], &b"ab"[..]),
        (b"a\xe2\x82\x1b[Db", b"ba"),
        (b"a\xa9", b"a"),
        (b"a\xc3\xc3\xb1", "a\u{f1}".as_bytes()),
        (b"a\xff", b"a"),
    ] {
        let mut editor = super::Editor::new();
        type_keys(&mut editor, typed, 4);
        let missed = Some(super::Missed::Character);
        assert_eq!((editor.line(), editor.missed()), (line, missed));
    }
    let mut editor = super::Editor::new();
    assert!(type_keys(&mut editor, b"a\xc3\n", 4).1);
    assert_eq!(editor.missed(), Some(super::Missed::Character));
    assert!(!holds(&editor, b"\xc3"));
    type_keys(&mut editor, b"\xf0\x9f\x94", 4);
    assert!(holds(&editor, b"\xf0\x9f\x94"));
    editor.finish(false);
    assert!(!holds(&editor, b"\xf0"), "nothing of a secret is left");
}

#[test]
fn letters_of_several_bytes_are_edited_whole() {
    let mut editor = super::Editor::new();
    let keys = "\u{f1}\u{20ac}\u{e9}a\x1b[D\x1b[D\x7f\u{fa}\x1b[C\x1b[3~\x1b[Hb\x1b[3~";
    let (cells, _) = type_keys(&mut editor, keys.as_bytes(), 8);
    assert_eq!(core::str::from_utf8(editor.line()), Ok("b\u{fa}\u{e9}"));
    assert_eq!(cells.text()[0], "> b\u{fa}\u{e9}   ");
    assert_eq!(cells.cursor, Some((3, 0)));
    assert!(!holds(&editor, b"\x82"), "nothing of the euro is left");
}

/// Whatever is typed, the line is text of characters that can be typed, and
/// the screen shows it.
#[test]
fn any_keys_leave_a_line_that_the_screen_shows() {
    let pieces = [
        "\x1b[C", "\x1b[D", "\x1b[D", "\x1b[H", "\x1b[F", "\x1b[3~", "\x7f", "a", "\u{f1}",
        "\u{20ac}", "\u{e9}", " b", "\u{301}", "\x1b[A",
    ];
    let mut seed = 1_u32;
    let rounds = if cfg!(miri) { 2 } else { 400 };
    for _ in 0..rounds {
        let mut editor = super::Editor::new();
        let mut keys = Vec::new();
        for _ in 0..40 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let [_, broken, pick, _] = seed.to_le_bytes();
            let piece = pieces[usize::from(pick) % pieces.len()].as_bytes();
            keys.extend_from_slice(&piece[usize::from(broken % 16 == 0)..]);
        }
        let (cells, _) = type_keys(&mut editor, &keys, 50);
        let line = core::str::from_utf8(editor.line()).unwrap();
        assert!(line.chars().all(super::typable), "{line}");
        let shown = cells.text().concat();
        assert_eq!(shown.trim_end(), std::format!("> {line}").trim_end());
        let after = editor.line().len();
        type_keys(&mut editor, "\u{f1}".as_bytes(), 50);
        assert_eq!(editor.line().len(), after + 2);
    }
}

/// The names of files are in this form, so a line needs no change to name
/// one.
#[test]
fn a_line_is_in_normalization_form_c() {
    let last = if cfg!(miri) { '\u{ff}' } else { char::MAX };
    let typed: Vec<char> = (char::MIN..=last)
        .filter(|&typed| super::typable(typed))
        .collect();
    let firsts = if cfg!(miri) { &typed[..1] } else { &typed };
    for first in firsts {
        for second in &typed {
            let pair = std::format!("{first}{second}");
            assert!(unicode_normalization::is_nfc(&pair), "{pair}");
        }
    }
    let drawn = |letter: &char| glyph(*letter) != glyph('?') || *letter == '?';
    assert!(typed.iter().all(drawn) && typed.contains(&'\u{f1}'));
}

#[test]
fn enter_ends_a_line_inside_a_sequence_too() {
    for typed in [&b"rm a\x1b\r"[..], b"rm a\x1b[\n", b"rm a\x1b[1\n"] {
        let mut editor = super::Editor::new();
        assert!(type_keys(&mut editor, typed, 20).1);
        assert_eq!((editor.line(), editor.missed()), (&b"rm a"[..], None));
        editor.finish(true);
        type_keys(&mut editor, b"ls", 20);
        assert_eq!(editor.line(), b"ls");
    }
}

#[test]
fn the_echo_redraws_only_what_changed() {
    let mut editor = super::Editor::new();
    let mut echo = Vec::new();
    for &key in b"abc\x1b[D" {
        echo.clear();
        editor.key(key, &mut |bytes| echo.extend_from_slice(bytes));
    }
    assert_eq!(echo, b"\x1b[1D");
    echo.clear();
    editor.key(b'x', &mut |bytes| echo.extend_from_slice(bytes));
    assert_eq!(echo, b"xc\x1b[1D");
}

#[test]
fn utf8_text_and_paper_colors_are_drawn() {
    let mut grid = Grid::new(10, 1);
    let mut cells = Cells::new(10, 1);
    grid.write("a·ñ\x1b[41mx\x1b[49my".as_bytes(), &mut cells);
    grid.write(b"\xc3", &mut cells);
    grid.write(b"\xa1\xff\xe2\x94z", &mut cells);
    assert_eq!(cells.text(), ["a·ñxyá??z "]);
    let papers: Vec<Option<u8>> = cells.rows[0][..5].iter().map(|cell| cell.paper).collect();
    assert_eq!(papers, [None, None, None, Some(1), None]);
}

#[test]
fn mix_blends_each_channel_by_coverage() {
    assert_eq!(mix(0x0010_2030, 0x00f0_e0d0, 0), 0x0010_2030);
    assert_eq!(mix(0x0010_2030, 0x00f0_e0d0, LEVELS), 0x00f0_e0d0);
    assert_eq!(mix(0, 0x00ff_ffff, 5), 0x0055_5555);
    assert_eq!(mix(0, 0x00ff_ffff, 99), 0x00ff_ffff);
}

#[test]
fn a_lead_byte_after_a_cut_character_starts_the_next() {
    let mut grid = Grid::new(4, 1);
    let mut cells = Cells::new(4, 1);
    grid.write(b"\xc3\xc3\xb1\xe2\x94\xc3\xa1", &mut cells);
    assert_eq!(cells.text(), ["?\u{f1}?\u{e1}"]);
}

#[test]
fn overlong_and_invalid_characters_are_drawn_as_question_marks() {
    let mut grid = Grid::new(5, 1);
    let mut cells = Cells::new(5, 1);
    grid.write(
        b"\xe0\x81\x81\xf0\x80\x81\x81\xed\xa0\x80\xf4\x90\x80\x80a",
        &mut cells,
    );
    assert_eq!(cells.text(), ["????a"]);
}

#[test]
fn a_scale_of_zero_draws_at_size() {
    assert_eq!(
        coverage(glyph('A'), 0, 3, 12),
        coverage(glyph('A'), 1, 3, 12)
    );
}

/// A random stream of 25,000 bytes, rich in escapes and UTF-8 leads, written
/// seven bytes at a time, leaves the cursor inside the grid; each `seed`
/// gives another stream.
fn any_byte_stream_stays_inside_the_grid(mut seed: u32) {
    let mut grid = Grid::new(3, 2);
    let mut cells = Cells::new(3, 2);
    let alphabet = [0x1b, b'[', b'9', b';', b'\n', 0xc3, 0xe2, 0x94];
    let bytes: Vec<u8> = (0..25_000)
        .map(|_| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let [_, random, pick, _] = seed.to_le_bytes();
            alphabet
                .get(usize::from(pick % 10))
                .copied()
                .unwrap_or(random)
        })
        .collect();
    for chunk in bytes.chunks(7) {
        grid.write(chunk, &mut cells);
    }
    assert!(
        cells
            .cursor
            .is_some_and(|(column, row)| column < 3 && row < 2)
    );
}

#[test]
fn any_byte_stream_stays_inside_the_grid_0() {
    any_byte_stream_stays_inside_the_grid(1);
}

#[test]
fn any_byte_stream_stays_inside_the_grid_1() {
    any_byte_stream_stays_inside_the_grid(2);
}

#[test]
fn any_byte_stream_stays_inside_the_grid_2() {
    any_byte_stream_stays_inside_the_grid(3);
}

#[test]
fn any_byte_stream_stays_inside_the_grid_3() {
    any_byte_stream_stays_inside_the_grid(4);
}

#[test]
fn printable_text_cannot_clear_or_overwrite_the_screen() {
    let mut grid = Grid::new(12, 2);
    let mut cells = Cells::new(12, 2);
    grid.write(b"secret\n", &mut cells);
    let hostile: std::string::String = "\x1b[2J\x1b[H\r\x08\u{9b}2J"
        .chars()
        .map(printable)
        .collect();
    grid.write(hostile.as_bytes(), &mut cells);
    assert_eq!(cells.text(), ["secret      ", "?[2J?[H???2J"]);
    assert_eq!(printable('ñ'), 'ñ');
}

#[test]
fn a_full_hd_screen_fits_at_scale_one() {
    let inside = |pixels: usize| pixels - 2 * super::MARGIN;
    assert!(inside(1920) / WIDTH <= super::MAX_COLUMNS);
    assert!(inside(1080) / HEIGHT <= super::MAX_ROWS);
}

/// Counts the cells drawn, to show that a scroll draws only what changes.
struct Counted {
    cells: Cells,
    drawn: usize,
}

impl Screen for Counted {
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        self.drawn = self.drawn.saturating_add(1);
        self.cells.draw(column, row, cell, cursor);
    }
}

#[test]
fn a_scroll_draws_only_the_cells_that_change() {
    let mut grid = Grid::new(6, 3);
    let mut screen = Counted {
        cells: Cells::new(6, 3),
        drawn: 0,
    };
    grid.write(b"ab\n\x1b[31mcd\x1b[0m\nef", &mut screen);
    for line in [&b"\nghij"[..], b"\n", b"\n\x1b[42m \x1b[0m", b"\n\n\n\n"] {
        grid.write(line, &mut screen);
        let kept: Vec<_> = (0..3)
            .map(|row| {
                (0..6)
                    .map(|column| grid.cell(column, row))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(screen.cells.rows, kept, "{:?}", screen.cells.text());
    }
    screen.drawn = 0;
    grid.write(b"\n", &mut screen);
    assert!(
        screen.drawn <= 4,
        "a blank screen redrew {} cells",
        screen.drawn
    );
}

#[test]
fn a_full_height_grid_scrolls_inside_its_rows() {
    let rows = super::MAX_ROWS;
    let mut grid = Grid::new(2, rows);
    let mut screen = Cells::new(2, rows);
    for _ in 0..=rows {
        grid.write(b"x\n", &mut screen);
    }
    assert_eq!(grid.cell(0, rows - 1), Cell::blank());
    assert_eq!(grid.cell(0, rows - 2).glyph, glyph('x'));
}

#[test]
fn a_glyph_row_picks_the_shade_of_each_pixel() {
    let shades: super::Shades = core::array::from_fn(|level| u32::try_from(level).unwrap() * 10);
    let mut full_ink = false;
    for scale in [0, 1, 2] {
        for y in 0..HEIGHT * scale.max(1) {
            let mut pixels = [u32::MAX; 2 * WIDTH];
            super::glyph_row(glyph('A'), scale, y, &shades, &mut pixels);
            for (x, &pixel) in pixels.iter().enumerate() {
                let level = coverage(glyph('A'), scale, x, y);
                full_ink |= level == LEVELS;
                assert_eq!(pixel, u32::from(level) * 10);
            }
        }
    }
    assert!(full_ink, "no pixel reached the last shade");
    super::glyph_row(glyph('A'), 1, 0, &shades, &mut []);
}

/// A screen of pixels a [`BootLog`] draws on, all of one color at first.
struct Pixels {
    width: usize,
    colors: Vec<u32>,
}

#[expect(
    clippy::arithmetic_side_effects,
    reason = "screens of a few hundred pixels"
)]
impl Pixels {
    const UNTOUCHED: u32 = 0x00ff_00ff;

    fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            colors: std::vec![Self::UNTOUCHED; width * height],
        }
    }

    fn set(&mut self) -> impl FnMut(usize, usize, u32) {
        |x, y, color| {
            assert!(x < self.width, "column {x} is off the screen");
            self.colors[y * self.width + x] = color;
        }
    }

    /// Whether row `row`, of `columns` characters, shows `text` and nothing
    /// after it.
    fn row_shows(&self, row: usize, columns: usize, text: &str) -> bool {
        let mut characters = text.chars().chain(core::iter::repeat(' '));
        (0..columns).all(|column| {
            let glyph = glyph(characters.next().unwrap());
            (0..HEIGHT).all(|y| {
                (0..WIDTH).all(|x| {
                    let place = (MARGIN + row * HEIGHT + y) * self.width;
                    self.colors[place + MARGIN + column * WIDTH + x]
                        == mix(BACKGROUND, PALETTE[7], coverage(glyph, 1, x, y))
                })
            })
        })
    }
}

/// The size in pixels of a screen of `columns` by `rows` characters.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "screens of a few characters"
)]
fn boot_screen(columns: usize, rows: usize) -> (usize, usize) {
    (2 * MARGIN + columns * WIDTH, 2 * MARGIN + rows * HEIGHT)
}

#[test]
fn a_boot_log_goes_on_at_the_top_and_marks_its_end() {
    let (width, height) = boot_screen(4, 3);
    let mut pixels = Pixels::new(width, height);
    let mut log = BootLog::new(width, height).unwrap();
    log.clear(&mut pixels.set());
    for (bytes, rows) in [
        ("", ["", "", ""]),
        ("ab\r\n", ["ab", "", ""]),
        ("full", ["ab", "full", ""]),
        ("\nñ\u{7}~", ["", "full", "???~"]),
        ("over", ["over", "", "???~"]),
        ("lap\n", ["", "lap", ""]),
        ("\n\n", ["", "", ""]),
    ] {
        log.write(bytes.as_bytes(), &mut pixels.set());
        for (row, text) in rows.iter().enumerate() {
            assert!(pixels.row_shows(row, 4, text), "row {row} after {bytes:?}");
        }
    }
}

#[test]
fn a_boot_log_draws_only_inside_its_margins() {
    let step = if cfg!(miri) { 16 } else { 1 };
    let bytes: Vec<u8> = (0..=u8::MAX).step_by(step).chain(*b"\n\n\n\n").collect();
    for (width, height) in [
        boot_screen(1, 2),
        (2 * MARGIN + 2 * WIDTH - 1, 2 * MARGIN + 3 * HEIGHT - 1),
        (2 * MARGIN + 2 * WIDTH + 1, 2 * MARGIN + 3 * HEIGHT + 1),
        (107, 131),
    ] {
        let mut pixels = Pixels::new(width, height);
        let mut log = BootLog::new(width, height).unwrap();
        log.clear(&mut pixels.set());
        log.write(&bytes, &mut pixels.set());
        let grid = |size: usize, cell: usize| MARGIN..size - MARGIN - (size - 2 * MARGIN) % cell;
        for (place, color) in pixels.colors.iter().enumerate() {
            let (x, y) = (place % width, place / width);
            let inside = grid(width, WIDTH).contains(&x) && grid(height, HEIGHT).contains(&y);
            assert_eq!(*color != Pixels::UNTOUCHED, inside, "pixel {x}, {y}");
        }
    }
}

#[test]
fn a_boot_log_needs_two_rows_of_a_character() {
    let (width, height) = boot_screen(1, 2);
    assert!(BootLog::new(width, height).is_some());
    assert!(BootLog::new(usize::MAX, usize::MAX).is_some());
    for (width, height) in [(width - 1, height), (width, height - 1), (0, 0)] {
        assert!(BootLog::new(width, height).is_none(), "{width}x{height}");
    }
}

#[test]
fn keys_typed_while_a_program_runs_come_first_and_ctrl_c_forgets_them() {
    let mut ahead = Ahead::default();
    assert!(!ahead.stops(b'a') && !ahead.stops(b'b'));
    let next = |ahead: &mut Ahead| {
        let mut later = Some(b'z');
        ahead.next_key(|| later.take().ok_or("closed"))
    };
    assert_eq!(next(&mut ahead), Ok(b'a'));
    assert!(!ahead.stops(b'c'));
    let keys = [(); 3].map(|()| next(&mut ahead));
    assert_eq!(keys, [Ok(b'b'), Ok(b'c'), Ok(b'z')]);
    assert!(!ahead.stops(b'd') && ahead.stops(STOP));
    assert_eq!(next(&mut ahead), Ok(b'z'));
    assert_eq!(ahead.next_key(|| Err("closed")), Err("closed"));
}
