//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;

use adkos_console::{
    BACKGROUND, CURSOR, Cell, Grid, HEIGHT, LEVELS, MARGIN, MAX_COLUMNS, MAX_ROWS, PALETTE, Screen,
    Shades, WIDTH, glyph, glyph_row, mix,
};
use adkos_user::screen::{MESSAGE_HANDLES, Request, SINCE, TextRequest, speaks};
use adkos_user::{Framebuffer, MAX_MESSAGE, Text, clock, display, driver, protocol, write};
use zeroize::Zeroize;

adkos_user::entry!(main);

const SCREEN: u64 = 0;
const CONSOLE: u64 = 1;
const TEXT: u64 = 2;
/// The only level spoken with a writer, since it sends no `hello`.
const LEVEL: u32 = speaks::<SINCE>().max;
/// How many lines test mode writes on a full grid, each scrolling it, to
/// time it.
const SCROLLS: usize = 16;
/// The scale of the glyphs on a large screen.
const LARGE_SCALE: usize = 2;

/// `rgb`, a `0xRRGGBB` color, as a pixel of `framebuffer`.
fn pixel(framebuffer: &Framebuffer, rgb: u32) -> u32 {
    if framebuffer.format() == display::RGB {
        rgb >> 16 & 0xff | rgb & 0xff00 | (rgb & 0xff) << 16
    } else {
        rgb
    }
}

/// Paints `framebuffer` with the background color in one pass, a glyph's
/// width at a time, and reads a sample of it back, so a mapping that does not
/// reach the screen is caught without drawing anything but the background.
fn clear_and_check(framebuffer: &mut Framebuffer) -> bool {
    let paper = pixel(framebuffer, BACKGROUND);
    for y in 0..framebuffer.height() {
        for x in (0..framebuffer.width()).step_by(WIDTH) {
            framebuffer.set_row(x, y, &[paper; WIDTH]);
        }
    }
    (0..framebuffer.height())
        .step_by(7)
        .flat_map(|y| (0..framebuffer.width()).step_by(13).map(move |x| (x, y)))
        .all(|(x, y)| framebuffer.get(x, y) == Some(paper))
}

/// The grid drawn on a framebuffer: cells `scale` times the glyph size,
/// inside a margin of [`MARGIN`] times `scale` pixels.
struct Cells<'a> {
    framebuffer: &'a mut Framebuffer,
    scale: usize,
}

impl Cells<'_> {
    fn margin(&self) -> usize {
        margin(self.scale)
    }
}

/// The margin around the grid at `scale`.
#[expect(clippy::arithmetic_side_effects, reason = "the scale is 1 or 2")]
const fn margin(scale: usize) -> usize {
    MARGIN * scale
}

impl Screen for Cells<'_> {
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "cells lie inside the grid, which fits the framebuffer at a scale of 1 or 2; \
                  colors are taken modulo the palette's length, and coverage is at most LEVELS"
    )]
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        let ink = PALETTE[usize::from(cell.ink) % PALETTE.len()];
        let paper = cell.paper.map_or(BACKGROUND, |paper| {
            PALETTE[usize::from(paper) % PALETTE.len()]
        });
        let mut shades: Shades = [0; LEVELS as usize + 1];
        for (level, shade) in (0..=LEVELS).zip(&mut shades) {
            *shade = pixel(self.framebuffer, mix(paper, ink, level));
        }
        let bar = pixel(self.framebuffer, CURSOR);
        let scale = self.scale.clamp(1, LARGE_SCALE);
        let (width, height) = (WIDTH * scale, HEIGHT * scale);
        let left = self.margin() + column * width;
        let top = self.margin() + row * height;
        let mut line = [0; WIDTH * LARGE_SCALE];
        let line = &mut line[..width];
        for y in (0..height).step_by(scale) {
            glyph_row(cell.glyph, scale, y, &shades, line);
            if cursor {
                line.iter_mut()
                    .take(2 * scale)
                    .for_each(|color| *color = bar);
            }
            for copy in y..y + scale {
                self.framebuffer.set_row(left, top + copy, line);
            }
        }
    }
}

fn main(argument: u64) -> u64 {
    let Ok(mut framebuffer) = Framebuffer::open(SCREEN) else {
        return 1;
    };
    let scale = scale(&framebuffer);
    let mut grid = grid(&framebuffer, scale);
    let (columns, rows) = grid.size();
    let start = clock();
    if !clear_and_check(&mut framebuffer) {
        return 2;
    }
    let paint = clock().saturating_sub(start);
    let mut cells = Cells {
        framebuffer: &mut framebuffer,
        scale,
    };
    if argument & driver::TEST_MODE != 0 {
        time_drawing(&mut cells, &mut grid, paint);
        grid = Grid::new(columns, rows);
        if !clear_and_check(cells.framebuffer) {
            return 2;
        }
    }
    grid.write(b"", &mut cells);
    let Some(line) = report(&framebuffer, &grid, scale) else {
        return 3;
    };
    if write(CONSOLE, line.as_bytes()).is_err() {
        return 3;
    }
    protocol::limit(TEXT, MESSAGE_HANDLES);
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        let Ok((header, body, handle)) = protocol::wait_message(TEXT, &mut buffer) else {
            return 4;
        };
        if let Some(handle) = handle {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the display takes no handles: one sent to it is closed, and a failed close leaves nothing to undo"
            )]
            let _ = adkos_user::close(handle);
        } else if let Ok(Request::Text(TextRequest { data, .. })) =
            Request::decode(&header, body, &[], LEVEL)
        {
            let mut cells = Cells {
                framebuffer: &mut framebuffer,
                scale,
            };
            grid.write(data.0, &mut cells);
        }
        buffer.zeroize();
    }
}

/// Logs how many milliseconds painting the whole screen took (`paint`),
/// drawing every cell of the empty grid, and writing `SCROLLS` lines on
/// `grid` once it is full, each line scrolling every row, so a test mode
/// report shows a console that got slower. The caller clears the screen
/// and the grid afterwards.
fn time_drawing(cells: &mut Cells<'_>, grid: &mut Grid, paint: u64) {
    let (columns, rows) = grid.size();
    let blank = Cell {
        glyph: glyph(' '),
        ink: 0,
        paper: None,
    };
    let start = clock();
    for row in 0..rows {
        for column in 0..columns {
            cells.draw(column, row, blank, false);
        }
    }
    let redraw = clock().saturating_sub(start);
    for number in 0..rows {
        write_line(grid, cells, number);
    }
    let start = clock();
    for number in rows..rows.saturating_add(SCROLLS) {
        write_line(grid, cells, number);
    }
    let scrolls = clock().saturating_sub(start);
    let mut line = Text::<96>::new();
    if write!(
        line,
        "display timing paint-ms={paint} redraw-ms={redraw} scroll-{SCROLLS}-ms={scrolls}"
    )
    .is_ok()
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a lost console line changes nothing the display does"
        )]
        let _ = write(CONSOLE, line.as_bytes());
    }
}

/// Writes line number `line` on `grid`: digits that differ from those of
/// the lines next to it in every column but the last, which stays blank so
/// the line does not wrap, so a scroll changes almost every cell.
fn write_line(grid: &mut Grid, cells: &mut Cells<'_>, line: usize) {
    let (columns, _) = grid.size();
    let mut text = [b' '; MAX_COLUMNS];
    for (column, byte) in text.iter_mut().enumerate().take(columns.saturating_sub(1)) {
        *byte = b'0'.saturating_add(u8::try_from(column.wrapping_add(line) % 10).unwrap_or(0));
    }
    grid.write(
        text.get(..columns.saturating_sub(1)).unwrap_or_default(),
        cells,
    );
    grid.write(b"\n", cells);
}

/// 2 when the glyphs drawn at their size would make a grid larger than
/// [`MAX_COLUMNS`] by [`MAX_ROWS`] cells, 1 otherwise.
fn scale(framebuffer: &Framebuffer) -> usize {
    let large = framebuffer.width() > WIDTH * MAX_COLUMNS + 2 * MARGIN
        || framebuffer.height() > HEIGHT * MAX_ROWS + 2 * MARGIN;
    if large { LARGE_SCALE } else { 1 }
}

/// The grid of cells that fits inside the margins of `framebuffer`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "the scale is 1 or 2, so the margins and cell sizes are small constants"
)]
fn grid(framebuffer: &Framebuffer, scale: usize) -> Grid {
    let inside = |size: usize| size.saturating_sub(2 * margin(scale));
    Grid::new(
        inside(framebuffer.width()) / (WIDTH * scale),
        inside(framebuffer.height()) / (HEIGHT * scale),
    )
}

/// The line that reports the screen's size, format and text grid.
fn report(framebuffer: &Framebuffer, grid: &Grid, scale: usize) -> Option<Text<96>> {
    let (columns, rows) = grid.size();
    let format = if framebuffer.format() == display::RGB {
        "rgb"
    } else {
        "bgr"
    };
    let mut line = Text::new();
    write!(
        line,
        "display ok {}x{} {format} text={columns}x{rows} scale={scale} margin={}",
        framebuffer.width(),
        framebuffer.height(),
        margin(scale),
    )
    .ok()?;
    Some(line)
}
