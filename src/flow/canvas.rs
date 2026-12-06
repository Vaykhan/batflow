//! A character grid for drawing boxes and edges with box-drawing characters.
//!
//! Line cells store which directions they connect (up, down, left, right), so
//! lines that meet or cross merge into the right junction character.

use nu_ansi_term::Style;
use unicode_width::UnicodeWidthChar;

pub(crate) const UP: u8 = 1;
pub(crate) const DOWN: u8 = 2;
pub(crate) const LEFT: u8 = 4;
pub(crate) const RIGHT: u8 = 8;

#[derive(Debug, Clone, PartialEq)]
enum Cell {
    Empty,
    Line {
        bits: u8,
        style: Style,
    },
    Glyph {
        ch: char,
        style: Style,
    },
    /// The right half of a double-width character.
    Skip,
}

pub(crate) struct Canvas {
    pub width: usize,
    pub height: usize,
    cells: Vec<Cell>,
}

fn line_char(bits: u8) -> char {
    match bits {
        b if b == UP | DOWN => '│',
        b if b == LEFT | RIGHT => '─',
        b if b == DOWN | RIGHT => '┌',
        b if b == DOWN | LEFT => '┐',
        b if b == UP | RIGHT => '└',
        b if b == UP | LEFT => '┘',
        b if b == UP | DOWN | RIGHT => '├',
        b if b == UP | DOWN | LEFT => '┤',
        b if b == DOWN | LEFT | RIGHT => '┬',
        b if b == UP | LEFT | RIGHT => '┴',
        b if b == UP | DOWN | LEFT | RIGHT => '┼',
        UP | DOWN => '│',
        LEFT | RIGHT => '─',
        _ => ' ',
    }
}

impl Canvas {
    pub(crate) fn new(width: usize, height: usize) -> Canvas {
        Canvas {
            width,
            height,
            cells: vec![Cell::Empty; width * height],
        }
    }

    fn cell(&mut self, x: usize, y: usize) -> Option<&mut Cell> {
        if x < self.width && y < self.height {
            Some(&mut self.cells[y * self.width + x])
        } else {
            None
        }
    }

    /// Adds line directions to a cell. Text and glyphs are never overwritten.
    pub(crate) fn add_bits(&mut self, x: usize, y: usize, bits: u8, style: Style) {
        if let Some(cell) = self.cell(x, y) {
            match cell {
                Cell::Empty => *cell = Cell::Line { bits, style },
                Cell::Line { bits: b, style: s } => {
                    *b |= bits;
                    *s = style;
                }
                Cell::Glyph { .. } | Cell::Skip => {}
            }
        }
    }

    /// Like `add_bits`, but keeps the style the cell already has.
    pub(crate) fn add_bits_keep_style(&mut self, x: usize, y: usize, bits: u8, style: Style) {
        if let Some(cell) = self.cell(x, y) {
            match cell {
                Cell::Line { bits: b, .. } => *b |= bits,
                _ => self.add_bits(x, y, bits, style),
            }
        }
    }

    pub(crate) fn has_bits(&self, x: usize, y: usize, bits: u8) -> bool {
        x < self.width
            && y < self.height
            && matches!(self.cells[y * self.width + x], Cell::Line { bits: b, .. } if b & bits != 0)
    }

    pub(crate) fn style_at(&self, x: usize, y: usize) -> Style {
        match self.cells.get(y * self.width + x) {
            Some(Cell::Line { style, .. }) | Some(Cell::Glyph { style, .. }) => *style,
            _ => Style::default(),
        }
    }

    pub(crate) fn glyph(&mut self, x: usize, y: usize, ch: char, style: Style) {
        if let Some(cell) = self.cell(x, y) {
            *cell = Cell::Glyph { ch, style };
        }
    }

    pub(crate) fn hline(&mut self, x0: usize, x1: usize, y: usize, style: Style) {
        let (a, b) = (x0.min(x1), x0.max(x1));
        for x in a..=b {
            let mut bits = 0;
            if x > a {
                bits |= LEFT;
            }
            if x < b {
                bits |= RIGHT;
            }
            self.add_bits(x, y, bits, style);
        }
    }

    pub(crate) fn vline(&mut self, x: usize, y0: usize, y1: usize, style: Style) {
        let (a, b) = (y0.min(y1), y0.max(y1));
        for y in a..=b {
            let mut bits = 0;
            if y > a {
                bits |= UP;
            }
            if y < b {
                bits |= DOWN;
            }
            self.add_bits(x, y, bits, style);
        }
    }

    /// Draws a rectangle outline.
    pub(crate) fn rect(&mut self, x: usize, y: usize, w: usize, h: usize, style: Style) {
        let (r, b) = (x + w - 1, y + h - 1);
        self.hline(x, r, y, style);
        self.hline(x, r, b, style);
        self.vline(x, y, b, style);
        self.vline(r, y, b, style);
    }

    /// Writes text starting at (x, y), at most `max` columns wide. Text that
    /// does not fit ends with '…'. Returns the number of columns used.
    pub(crate) fn text(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        style: Style,
        max: usize,
    ) -> usize {
        let mut col = 0;
        let total: usize = text.chars().map(|c| c.width().unwrap_or(0)).sum();
        let limit = if total > max {
            max.saturating_sub(1)
        } else {
            max
        };
        for ch in text.chars() {
            let w = ch.width().unwrap_or(0);
            if w == 0 {
                continue;
            }
            if col + w > limit {
                break;
            }
            self.glyph(x + col, y, ch, style);
            if w == 2 {
                if let Some(cell) = self.cell(x + col + 1, y) {
                    *cell = Cell::Skip;
                }
            }
            col += w;
        }
        if total > max && max > 0 {
            self.glyph(x + col, y, '…', style);
            col += 1;
        }
        col
    }

    /// Writes a line made of styled spans, at most `max` columns wide, ending
    /// with '…' if it does not fit.
    pub(crate) fn spans(&mut self, x: usize, y: usize, spans: &[(Style, String)], max: usize) {
        let total: usize = spans
            .iter()
            .flat_map(|(_, s)| s.chars())
            .map(|c| c.width().unwrap_or(0))
            .sum();
        let limit = if total > max {
            max.saturating_sub(1)
        } else {
            max
        };
        let mut col = 0;
        let mut last_style = Style::default();
        'outer: for (style, text) in spans {
            last_style = *style;
            for ch in text.chars() {
                let w = ch.width().unwrap_or(0);
                if w == 0 {
                    continue;
                }
                if col + w > limit {
                    break 'outer;
                }
                if ch != ' ' {
                    self.glyph(x + col, y, ch, *style);
                }
                if w == 2 {
                    if let Some(cell) = self.cell(x + col + 1, y) {
                        *cell = Cell::Skip;
                    }
                }
                col += w;
            }
        }
        if total > max && max > 0 {
            self.glyph(x + col, y, '…', last_style);
        }
    }

    /// Renders one row, with escape sequences if `colored`. Trailing blanks are dropped.
    pub(crate) fn render_row(&self, y: usize, colored: bool) -> String {
        let row = &self.cells[y * self.width..(y + 1) * self.width];
        let end = row
            .iter()
            .rposition(|c| *c != Cell::Empty)
            .map_or(0, |p| p + 1);
        let mut out = String::new();
        let mut run = String::new();
        let mut run_style = Style::default();
        for cell in &row[..end] {
            let (ch, style) = match cell {
                Cell::Empty => (' ', Style::default()),
                Cell::Line { bits, style } => (line_char(*bits), *style),
                Cell::Glyph { ch, style } => (*ch, *style),
                Cell::Skip => continue,
            };
            let style = if ch == ' ' { Style::default() } else { style };
            if style != run_style && !run.is_empty() {
                push_run(&mut out, &run, run_style, colored);
                run.clear();
            }
            run_style = style;
            run.push(ch);
        }
        push_run(&mut out, &run, run_style, colored);
        out
    }

    /// The row, padded with spaces to the full width.
    pub(crate) fn render_row_padded(&self, y: usize, colored: bool) -> String {
        let row = self.render_row(y, colored);
        let used = self.used_width(y);
        format!("{row}{}", " ".repeat(self.width - used))
    }

    fn used_width(&self, y: usize) -> usize {
        let row = &self.cells[y * self.width..(y + 1) * self.width];
        row.iter()
            .rposition(|c| *c != Cell::Empty)
            .map_or(0, |p| p + 1)
    }
}

fn push_run(out: &mut String, run: &str, style: Style, colored: bool) {
    if run.is_empty() {
        return;
    }
    if colored && style != Style::default() {
        out.push_str(&style.paint(run).to_string());
    } else {
        out.push_str(run);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junctions_merge() {
        let mut c = Canvas::new(5, 3);
        c.rect(0, 0, 5, 3, Style::default());
        c.vline(2, 2, 2, Style::default());
        c.add_bits(2, 2, DOWN, Style::default());
        assert_eq!(c.render_row(0, false), "┌───┐");
        assert_eq!(c.render_row(1, false), "│   │");
        assert_eq!(c.render_row(2, false), "└─┬─┘");
    }

    #[test]
    fn text_truncates() {
        let mut c = Canvas::new(10, 1);
        assert_eq!(c.text(0, 0, "abcdefgh", Style::default(), 5), 5);
        assert_eq!(c.render_row(0, false), "abcd…");
    }
}
