//! The gutter view: jump arrows drawn to the left of the listing, like the
//! text view of IDA or `objdump --visualize-jumps`.

use super::canvas::{Canvas, DOWN, UP};
use super::cfg::LineJump;
use super::FlowStyles;

/// Arcs beyond this many lanes are left out, longest first.
const MAX_LANES: usize = 10;

pub(crate) struct Gutter {
    /// The rendered gutter for each input line.
    rows: Vec<String>,
    /// What to print next to wrapped continuations of each line: only the
    /// vertical lines that pass through.
    continuations: Vec<String>,
    pub width: usize,
}

impl Gutter {
    pub(crate) fn row(&self, line: usize) -> &str {
        self.rows.get(line).map_or("", String::as_str)
    }

    pub(crate) fn continuation(&self, line: usize) -> &str {
        self.continuations.get(line).map_or("", String::as_str)
    }

    pub(crate) fn blank(&self) -> String {
        " ".repeat(self.width)
    }
}

pub(crate) fn build(
    jumps: &[LineJump],
    line_count: usize,
    styles: &FlowStyles,
    colored: bool,
) -> Option<Gutter> {
    if jumps.is_empty() || line_count == 0 {
        return None;
    }

    // Shorter arcs get the inner lanes, close to the code.
    let mut arcs: Vec<LineJump> = jumps
        .iter()
        .copied()
        .filter(|j| j.from < line_count && j.to < line_count)
        .collect();
    arcs.sort_by_key(|j| (j.from.abs_diff(j.to), j.from.min(j.to)));
    arcs.dedup();

    // Each lane keeps its spans sorted and disjoint, so a free lane is found
    // with a binary search.
    let mut lanes: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut placed: Vec<(LineJump, usize)> = Vec::new();
    let fits = |spans: &Vec<(usize, usize)>, lo: usize, hi: usize| -> bool {
        let p = spans.partition_point(|&(a, _)| a <= hi);
        p == 0 || spans[p - 1].1 < lo
    };
    for arc in arcs {
        let (lo, hi) = (arc.from.min(arc.to), arc.from.max(arc.to));
        let free = lanes.iter().position(|spans| fits(spans, lo, hi));
        let lane = match free {
            Some(l) => l,
            None if lanes.len() < MAX_LANES => {
                lanes.push(Vec::new());
                lanes.len() - 1
            }
            None => continue,
        };
        let spans = &mut lanes[lane];
        let p = spans.partition_point(|&(a, _)| a < lo);
        spans.insert(p, (lo, hi));
        placed.push((arc, lane));
    }

    let lane_count = lanes.len();
    let width = lane_count * 2 + 1;
    let mut canvas = Canvas::new(width, line_count);
    let col = |lane: usize| (lane_count - 1 - lane) * 2;

    // Outer lanes first, so inner arcs win the colour of shared cells.
    placed.sort_by_key(|&(_, lane)| std::cmp::Reverse(lane));
    for (arc, lane) in &placed {
        let style = if arc.conditional {
            styles.taken
        } else {
            styles.jump
        };
        let x = col(*lane);
        if arc.from == arc.to {
            canvas.glyph(x, arc.from, '↺', style);
            canvas.hline(x + 1, width - 1, arc.from, style);
            canvas.glyph(width - 1, arc.to, '►', style);
            continue;
        }
        canvas.vline(x, arc.from, arc.to, style);
        canvas.hline(x, width - 1, arc.from, style);
        canvas.hline(x, width - 1, arc.to, style);
        canvas.glyph(width - 1, arc.to, '►', style);
    }

    let rows = (0..line_count)
        .map(|y| canvas.render_row_padded(y, colored))
        .collect();

    // Continuation rows: vertical lines that go on to the next line.
    let mut cont = Canvas::new(width, line_count);
    for y in 0..line_count {
        for x in 0..width {
            if canvas.has_bits(x, y, DOWN) {
                cont.add_bits(x, y, UP | DOWN, canvas.style_at(x, y));
            }
        }
    }
    let continuations = (0..line_count)
        .map(|y| cont.render_row_padded(y, colored))
        .collect();

    Some(Gutter {
        rows,
        continuations,
        width,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_loop_and_forward_jump() {
        let jumps = [
            LineJump {
                from: 3,
                to: 1,
                conditional: true,
            },
            LineJump {
                from: 0,
                to: 4,
                conditional: false,
            },
        ];
        let g = build(&jumps, 5, &FlowStyles::plain(), false).unwrap();
        let rows: Vec<&str> = (0..5).map(|i| g.row(i)).collect();
        assert_eq!(rows, vec!["┌────", "│ ┌─►", "│ │  ", "│ └──", "└───►"]);
        assert_eq!(g.continuation(1), "│ │  ");
        assert_eq!(g.continuation(4), "     ");
    }
}
