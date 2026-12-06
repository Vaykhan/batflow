//! The graph view: each function drawn as boxed basic blocks joined by edges,
//! like the graph view of IDA or Ghidra.

use nu_ansi_term::Style;
use unicode_width::UnicodeWidthChar;

use super::canvas::{Canvas, DOWN};
use super::cfg::{EdgeKind, Exit, Function};
use super::FlowStyles;

/// A highlighted line: styled pieces of text, tabs already expanded.
pub(crate) type Spans = Vec<(Style, String)>;

/// Horizontal space between neighbouring nodes.
const GAP: f64 = 3.0;
/// Narrowest box content width.
const MIN_INNER: usize = 10;
/// Largest canvas (columns × rows) a graph may use.
const MAX_CELLS: usize = 4_000_000;

struct BlockContent {
    rows: Vec<Spans>,
    note: Option<String>,
    natural: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Block(usize),
    Dummy,
}

struct Node {
    kind: NodeKind,
    layer: usize,
    w: usize,
    h: usize,
    x: f64,
}

struct DrawEdge {
    kind: EdgeKind,
    back: bool,
    /// Node chain from source block to target block.
    nodes: Vec<usize>,
}

fn spans_width(spans: &Spans) -> usize {
    spans
        .iter()
        .flat_map(|(_, s)| s.chars())
        .map(|c| c.width().unwrap_or(0))
        .sum()
}

fn is_blank(spans: &Spans) -> bool {
    spans.iter().all(|(_, s)| s.trim().is_empty())
}

/// Removes `n` leading columns of spaces and trailing whitespace.
fn dedent(spans: &Spans, n: usize) -> Spans {
    let mut skip = n;
    let mut out: Spans = Vec::new();
    for (style, text) in spans {
        let mut t = text.as_str();
        while skip > 0 && t.starts_with(' ') {
            t = &t[1..];
            skip -= 1;
        }
        if !t.is_empty() {
            out.push((*style, t.to_string()));
        }
    }
    while let Some((_, last)) = out.last_mut() {
        let trimmed = last.trim_end().len();
        if trimmed == 0 {
            out.pop();
        } else {
            last.truncate(trimmed);
            break;
        }
    }
    out
}

fn leading_spaces(spans: &Spans) -> usize {
    let mut n = 0;
    for (_, text) in spans {
        let lead = text.len() - text.trim_start_matches(' ').len();
        n += lead;
        if lead < text.len() {
            break;
        }
    }
    n
}

fn note_for(exits: &[Exit]) -> Option<String> {
    let notes: Vec<String> = exits
        .iter()
        .filter_map(|e| match e {
            Exit::Return => None,
            Exit::Indirect => Some("⇢ indirect".to_string()),
            Exit::External(name) => Some(format!("⇢ {name}")),
            Exit::NoReturn(name) => Some(format!("✕ {name}")),
            Exit::Stop => Some("✕ stop".to_string()),
            Exit::FallsOff => Some("↓ falls through".to_string()),
        })
        .collect();
    (!notes.is_empty()).then(|| notes.join(", "))
}

/// Renders the graph of `func`. `lines[i]` is the highlighted text of input
/// line `func.first_line + i`. Tries to fit in `max_width` columns by
/// narrowing boxes; wider graphs are still drawn in full. Returns `None` for
/// graphs too large to draw.
pub(crate) fn render(
    func: &Function,
    lines: &[Spans],
    styles: &FlowStyles,
    colored: bool,
    max_width: usize,
) -> Option<Vec<String>> {
    let contents: Vec<BlockContent> = func
        .blocks
        .iter()
        .map(|b| {
            let raw: Vec<&Spans> = (b.first_line..=b.last_line)
                .filter(|&l| l >= func.first_line)
                .filter_map(|l| lines.get(l - func.first_line))
                .filter(|s| !is_blank(s))
                .collect();
            let indent = raw.iter().map(|s| leading_spaces(s)).min().unwrap_or(0);
            let rows: Vec<Spans> = raw.iter().map(|s| dedent(s, indent)).collect();
            let note = note_for(&b.exits);
            let natural = rows
                .iter()
                .map(spans_width)
                .chain(note.iter().map(|n| n.chars().count() + 2))
                .max()
                .unwrap_or(0)
                .max(MIN_INNER);
            BlockContent {
                rows,
                note,
                natural,
            }
        })
        .collect();

    let natural_max = contents
        .iter()
        .map(|c| c.natural)
        .max()
        .unwrap_or(MIN_INNER);
    let mut cap = natural_max.min(max_width.saturating_sub(4)).max(MIN_INNER);
    loop {
        let canvas = layout(func, &contents, styles, cap)?;
        if canvas.width <= max_width || cap <= 24 {
            return Some(
                (0..canvas.height)
                    .map(|y| canvas.render_row(y, colored))
                    .collect(),
            );
        }
        cap = (cap * 3 / 4).max(24).min(cap - 1);
    }
}

fn layout(
    func: &Function,
    contents: &[BlockContent],
    styles: &FlowStyles,
    cap: usize,
) -> Option<Canvas> {
    let n = func.blocks.len();

    // 1. Back edges, by depth-first search from the entry block.
    let edges: Vec<(usize, usize, EdgeKind)> = func
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(u, b)| b.edges.iter().map(move |e| (u, e.to, e.kind)))
        .collect();
    let mut back = vec![false; edges.len()];
    {
        let mut out: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (e, &(u, _, _)) in edges.iter().enumerate() {
            out[u].push(e);
        }
        let mut state = vec![0u8; n];
        for root in 0..n {
            if state[root] != 0 {
                continue;
            }
            let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
            state[root] = 1;
            while let Some(&mut (u, ref mut i)) = stack.last_mut() {
                if let Some(&e) = out[u].get(*i) {
                    *i += 1;
                    let v = edges[e].1;
                    match state[v] {
                        0 => {
                            state[v] = 1;
                            stack.push((v, 0));
                        }
                        1 => back[e] = true,
                        _ => {}
                    }
                } else {
                    state[u] = 2;
                    stack.pop();
                }
            }
        }
    }

    // 2. Layers: longest path over forward edges. Blocks nobody jumps to go
    //    below the block before them, in program order.
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (e, &(u, v, _)) in edges.iter().enumerate() {
        if !back[e] {
            preds[v].push(u);
            succs[u].push(v);
        }
    }
    // A topological order of the forward edges (which are acyclic), as close
    // to program order as possible. Each block goes one layer below its
    // deepest predecessor; blocks nobody jumps to go below the block before them.
    let mut layer = vec![0usize; n];
    {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        let mut indegree: Vec<usize> = preds.iter().map(Vec::len).collect();
        let mut ready: BinaryHeap<Reverse<usize>> =
            (0..n).filter(|&v| indegree[v] == 0).map(Reverse).collect();
        let mut done = vec![false; n];
        while let Some(Reverse(u)) = ready.pop() {
            layer[u] = if preds[u].is_empty() {
                if u > 0 && done[u - 1] {
                    layer[u - 1] + 1
                } else {
                    0
                }
            } else {
                preds[u].iter().map(|&p| layer[p] + 1).max().unwrap_or(0)
            };
            done[u] = true;
            for &v in &succs[u] {
                indegree[v] -= 1;
                if indegree[v] == 0 {
                    ready.push(Reverse(v));
                }
            }
        }
    }
    let layer_count = layer.iter().max().map_or(1, |m| m + 1);

    // 3. Nodes, with dummies along forward edges that skip layers.
    let mut nodes: Vec<Node> = (0..n)
        .map(|b| {
            let c = &contents[b];
            let inner = c.natural.min(cap).max(MIN_INNER);
            Node {
                kind: NodeKind::Block(b),
                layer: layer[b],
                w: inner + 4,
                h: c.rows.len().max(1) + 2,
                x: 0.0,
            }
        })
        .collect();
    let mut draw_edges: Vec<DrawEdge> = Vec::new();
    for (e, &(u, v, kind)) in edges.iter().enumerate() {
        let mut chain = vec![u];
        if !back[e] {
            for l in layer[u] + 1..layer[v] {
                nodes.push(Node {
                    kind: NodeKind::Dummy,
                    layer: l,
                    w: 1,
                    h: 0,
                    x: 0.0,
                });
                chain.push(nodes.len() - 1);
            }
        }
        chain.push(v);
        draw_edges.push(DrawEdge {
            kind,
            back: back[e],
            nodes: chain,
        });
    }

    // Adjacency between consecutive layers.
    let mut up: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut down: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for de in draw_edges.iter().filter(|d| !d.back) {
        for pair in de.nodes.windows(2) {
            down[pair[0]].push(pair[1]);
            up[pair[1]].push(pair[0]);
        }
    }

    // 4. Order within layers: program order, then barycenter sweeps.
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); layer_count];
    let mut key: Vec<f64> = vec![0.0; nodes.len()];
    for (i, node) in nodes.iter().enumerate() {
        key[i] = match node.kind {
            NodeKind::Block(b) => b as f64,
            NodeKind::Dummy => up[i].first().map_or(0.0, |&p| key[p] + 0.5),
        };
    }
    for i in 0..nodes.len() {
        layers[nodes[i].layer].push(i);
    }
    for l in &mut layers {
        l.sort_by(|a, b| key[*a].total_cmp(&key[*b]));
    }
    let mut pos = vec![0.0f64; nodes.len()];
    let set_pos = |layers: &Vec<Vec<usize>>, pos: &mut Vec<f64>| {
        for l in layers {
            for (i, &node) in l.iter().enumerate() {
                pos[node] = i as f64;
            }
        }
    };
    set_pos(&layers, &mut pos);
    for sweep in 0..8 {
        let downward = sweep % 2 == 0;
        let order: Vec<usize> = if downward {
            (1..layer_count).collect()
        } else {
            (0..layer_count.saturating_sub(1)).rev().collect()
        };
        for k in order {
            let mut bary: Vec<(f64, usize)> = layers[k]
                .iter()
                .map(|&node| {
                    let nb = if downward { &up[node] } else { &down[node] };
                    let b = if nb.is_empty() {
                        pos[node]
                    } else {
                        nb.iter().map(|&m| pos[m]).sum::<f64>() / nb.len() as f64
                    };
                    (b, node)
                })
                .collect();
            bary.sort_by(|a, b| a.0.total_cmp(&b.0));
            layers[k] = bary.into_iter().map(|(_, node)| node).collect();
            for (i, &node) in layers[k].iter().enumerate() {
                pos[node] = i as f64;
            }
        }
    }

    // 5. Horizontal placement: centre each node under its neighbours while
    //    keeping the order and the gaps.
    let widest = layers
        .iter()
        .map(|l| {
            l.iter().map(|&i| nodes[i].w as f64).sum::<f64>() + GAP * (l.len().max(1) - 1) as f64
        })
        .fold(0.0, f64::max);
    for l in &layers {
        let total: f64 =
            l.iter().map(|&i| nodes[i].w as f64).sum::<f64>() + GAP * (l.len().max(1) - 1) as f64;
        let mut x = (widest - total) / 2.0;
        for &i in l {
            nodes[i].x = x;
            x += nodes[i].w as f64 + GAP;
        }
    }
    let center = |nodes: &Vec<Node>, i: usize| nodes[i].x + nodes[i].w as f64 / 2.0;
    for sweep in 0..6 {
        let downward = sweep % 2 == 0;
        let order: Vec<usize> = if downward {
            (1..layer_count).collect()
        } else {
            (0..layer_count.saturating_sub(1)).rev().collect()
        };
        for k in order {
            let desired: Vec<f64> = layers[k]
                .iter()
                .map(|&i| {
                    let nb = if downward { &up[i] } else { &down[i] };
                    let c = if nb.is_empty() {
                        center(&nodes, i)
                    } else {
                        nb.iter().map(|&m| center(&nodes, m)).sum::<f64>() / nb.len() as f64
                    };
                    c - nodes[i].w as f64 / 2.0
                })
                .collect();
            let widths: Vec<f64> = layers[k].iter().map(|&i| nodes[i].w as f64).collect();
            let placed = place_in_order(&desired, &widths);
            for (j, &i) in layers[k].iter().enumerate() {
                nodes[i].x = placed[j];
            }
        }
    }
    let min_x = nodes.iter().map(|n| n.x).fold(f64::INFINITY, f64::min);
    let xs: Vec<usize> = nodes
        .iter()
        .map(|n| (n.x - min_x).round() as usize)
        .collect();

    // 6. Ports on box borders.
    // out_port[(edge, k)] / in_port: x of the edge's k-th segment ends.
    let mut out_ports: Vec<Vec<usize>> =
        draw_edges.iter().map(|d| vec![0; d.nodes.len()]).collect();
    let mut in_ports: Vec<Vec<usize>> = draw_edges.iter().map(|d| vec![0; d.nodes.len()]).collect();
    {
        let mut outgoing: Vec<Vec<(f64, usize, usize)>> = vec![Vec::new(); nodes.len()];
        let mut incoming: Vec<Vec<(f64, usize, usize)>> = vec![Vec::new(); nodes.len()];
        for (e, de) in draw_edges.iter().enumerate() {
            for k in 0..de.nodes.len() - 1 {
                let (a, b) = (de.nodes[k], de.nodes[k + 1]);
                // Back edges leave and enter on the right, towards their lanes.
                let toward_b = if de.back {
                    f64::MAX
                } else {
                    xs[b] as f64 + nodes[b].w as f64 / 2.0
                };
                let from_a = if de.back {
                    f64::MAX
                } else {
                    xs[a] as f64 + nodes[a].w as f64 / 2.0
                };
                outgoing[a].push((toward_b, e, k));
                incoming[b].push((from_a, e, k + 1));
            }
        }
        for i in 0..nodes.len() {
            for (list, ports) in [
                (&mut outgoing[i], &mut out_ports),
                (&mut incoming[i], &mut in_ports),
            ] {
                list.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                let k = list.len();
                for (j, &(_, e, seg)) in list.iter().enumerate() {
                    ports[e][seg] = match nodes[i].kind {
                        NodeKind::Dummy => xs[i],
                        NodeKind::Block(_) => {
                            let inner = nodes[i].w - 2;
                            xs[i] + 1 + ((j + 1) * inner) / (k + 1)
                        }
                    };
                }
            }
        }
    }

    // 7. Channels between layers and the tracks their horizontal runs use.
    //    Channel c lies above layer c; channel `layer_count` is below the last.
    let content_right = (0..nodes.len())
        .map(|i| xs[i] + nodes[i].w)
        .max()
        .unwrap_or(0);
    let mut lanes: Vec<usize> = vec![0; draw_edges.len()];
    let mut lane_count = 0;
    for (e, de) in draw_edges.iter().enumerate() {
        if de.back {
            lanes[e] = content_right + 1 + 2 * lane_count;
            lane_count += 1;
        }
    }
    // Track requests: (channel, from x, to x, edge, slot). Slots are segment
    // indices for forward edges; departure (0) and arrival (1) for back edges.
    let mut requests: Vec<(usize, usize, usize, usize, usize)> = Vec::new();
    let mut used: Vec<bool> = vec![false; layer_count + 1];
    let mut seg_track: Vec<Vec<Option<usize>>> = Vec::new();
    for (e, de) in draw_edges.iter().enumerate() {
        if de.back {
            let (u, v) = (de.nodes[0], de.nodes[1]);
            requests.push((nodes[u].layer + 1, out_ports[e][0], lanes[e], e, 0));
            requests.push((nodes[v].layer, lanes[e], in_ports[e][1], e, 1));
            seg_track.push(vec![None, None]);
        } else {
            for k in 0..de.nodes.len() - 1 {
                let c = nodes[de.nodes[k + 1]].layer;
                requests.push((c, out_ports[e][k], in_ports[e][k + 1], e, k));
            }
            seg_track.push(vec![None; de.nodes.len() - 1]);
        }
    }
    // Nest runs instead of crossing them: among runs going right, the one
    // starting furthest right takes the upper track; mirrored for runs going left.
    requests.sort_by_key(|&(c, from, to, _, _)| {
        let key = if to > from {
            (0, usize::MAX - from)
        } else {
            (1, from)
        };
        (c, key)
    });
    let mut tracks_of: Vec<Vec<Vec<(usize, usize)>>> = vec![Vec::new(); layer_count + 1];
    for &(c, from, to, e, slot) in &requests {
        used[c] = true;
        if from == to {
            continue;
        }
        let (lo, hi) = (from.min(to), from.max(to));
        let tracks = &mut tracks_of[c];
        let t = tracks
            .iter()
            .position(|spans| spans.iter().all(|&(x, y)| hi + 1 < x || lo > y + 1))
            .unwrap_or_else(|| {
                tracks.push(Vec::new());
                tracks.len() - 1
            });
        tracks[t].push((lo, hi));
        seg_track[e][slot] = Some(t);
    }

    // 8. Vertical positions.
    // A channel has a stub row below the boxes above it, its tracks, and an
    // arrow row above the boxes below it. The top channel needs no stub row
    // and the bottom one no arrow row.
    let stub = |c: usize| usize::from(c > 0);
    let channel_height: Vec<usize> = (0..=layer_count)
        .map(|c| {
            let t = tracks_of[c].len();
            if c == 0 || c == layer_count {
                if t > 0 {
                    t + 1
                } else {
                    0
                }
            } else if t > 0 || used[c] {
                t + 2
            } else {
                1
            }
        })
        .collect();
    let layer_height: Vec<usize> = (0..layer_count)
        .map(|k| {
            layers[k]
                .iter()
                .map(|&i| nodes[i].h)
                .max()
                .unwrap_or(1)
                .max(1)
        })
        .collect();
    let mut channel_y = vec![0; layer_count + 1];
    let mut layer_y = vec![0; layer_count];
    let mut y = 0;
    for k in 0..layer_count {
        channel_y[k] = y;
        y += channel_height[k];
        layer_y[k] = y;
        y += layer_height[k];
    }
    channel_y[layer_count] = y;
    let height = y + channel_height[layer_count];
    let width = content_right.max(if lane_count > 0 {
        content_right + 2 * lane_count
    } else {
        0
    }) + 1;

    // 9. Draw.
    if width.saturating_mul(height) > MAX_CELLS {
        return None;
    }
    let mut canvas = Canvas::new(width, height.max(1));
    for (i, node) in nodes.iter().enumerate() {
        let (x, y0) = (xs[i], layer_y[node.layer]);
        match node.kind {
            NodeKind::Block(b) => {
                for yy in y0 + 1..y0 + node.h - 1 {
                    for xx in x + 1..x + node.w - 1 {
                        canvas.glyph(xx, yy, ' ', Style::default());
                    }
                }
                canvas.rect(x, y0, node.w, node.h, styles.border);
                let inner = node.w - 4;
                for (r, row) in contents[b].rows.iter().enumerate() {
                    canvas.spans(x + 2, y0 + 1 + r, row, inner);
                }
                if let Some(note) = &contents[b].note {
                    canvas.text(
                        x + 2,
                        y0 + node.h - 1,
                        &format!(" {note} "),
                        styles.note,
                        inner,
                    );
                }
            }
            NodeKind::Dummy => {}
        }
    }

    let style_of = |kind: EdgeKind| match kind {
        EdgeKind::Taken => styles.taken,
        EdgeKind::NotTaken => styles.not_taken,
        EdgeKind::Jump | EdgeKind::Fall => styles.jump,
    };
    let bottom = |i: usize| -> usize {
        match nodes[i].kind {
            NodeKind::Block(_) => layer_y[nodes[i].layer] + nodes[i].h - 1,
            NodeKind::Dummy => layer_y[nodes[i].layer] + layer_height[nodes[i].layer] - 1,
        }
    };
    let arrow_row = |c: usize| channel_y[c] + channel_height[c] - 1;
    let track_row = |c: usize, t: usize| channel_y[c] + stub(c) + t;

    for (e, de) in draw_edges.iter().enumerate() {
        let style = style_of(de.kind);
        if de.back {
            let (u, v) = (de.nodes[0], de.nodes[1]);
            let (sx, tx, lane) = (out_ports[e][0], in_ports[e][1], lanes[e]);
            let (c1, c2) = (nodes[u].layer + 1, nodes[v].layer);
            let r1 = track_row(c1, seg_track[e][0].unwrap_or(0));
            let r2 = track_row(c2, seg_track[e][1].unwrap_or(0));
            let sy = bottom(u);
            canvas.add_bits_keep_style(sx, sy, DOWN, styles.border);
            canvas.vline(sx, sy + 1, r1, style);
            canvas.hline(sx, lane, r1, style);
            canvas.vline(lane, r2, r1, style);
            canvas.hline(tx, lane, r2, style);
            canvas.vline(tx, r2, arrow_row(c2), style);
            canvas.glyph(tx, arrow_row(c2), '▼', style);
            continue;
        }
        for k in 0..de.nodes.len() - 1 {
            let (a, b) = (de.nodes[k], de.nodes[k + 1]);
            let (sx, tx) = (out_ports[e][k], in_ports[e][k + 1]);
            let c = nodes[b].layer;
            let sy = bottom(a);
            let target_is_block = matches!(nodes[b].kind, NodeKind::Block(_));
            let end = if target_is_block {
                arrow_row(c)
            } else {
                layer_y[c]
            };
            if matches!(nodes[a].kind, NodeKind::Block(_)) {
                canvas.add_bits_keep_style(sx, sy, DOWN, styles.border);
            } else {
                canvas.vline(sx, layer_y[nodes[a].layer], sy, style);
            }
            match seg_track[e][k] {
                None => canvas.vline(sx, sy + 1, end, style),
                Some(t) => {
                    let r = track_row(c, t);
                    canvas.vline(sx, sy + 1, r, style);
                    canvas.hline(sx, tx, r, style);
                    canvas.vline(tx, r, end, style);
                }
            }
            if sy + 1 > end {
                // Adjacent rows: nothing to draw between them.
            }
            if target_is_block {
                canvas.glyph(tx, arrow_row(c), '▼', style);
            }
        }
    }

    Some(canvas)
}

/// Places items of the given widths in order, each as close as possible to its
/// desired left edge, at least `GAP` apart (least squares, by merging clusters).
fn place_in_order(desired: &[f64], widths: &[f64]) -> Vec<f64> {
    struct Cluster {
        first: usize,
        sum: f64,
        count: f64,
        width: f64,
    }
    let mut clusters: Vec<Cluster> = Vec::new();
    for i in 0..desired.len() {
        let mut cur = Cluster {
            first: i,
            sum: desired[i],
            count: 1.0,
            width: widths[i],
        };
        while let Some(prev) = clusters.last() {
            let prev_left = prev.sum / prev.count;
            let cur_left = cur.sum / cur.count;
            if prev_left + prev.width + GAP > cur_left {
                let shift = prev.width + GAP;
                cur = Cluster {
                    first: prev.first,
                    sum: prev.sum + cur.sum - cur.count * shift,
                    count: prev.count + cur.count,
                    width: prev.width + GAP + cur.width,
                };
                clusters.pop();
            } else {
                break;
            }
        }
        clusters.push(cur);
    }
    let mut out = vec![0.0; desired.len()];
    for (ci, c) in clusters.iter().enumerate() {
        let end = clusters.get(ci + 1).map_or(desired.len(), |n| n.first);
        let mut x = c.sum / c.count;
        for i in c.first..end {
            out[i] = x;
            x += widths[i] + GAP;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::cfg::analyze;
    use super::*;

    fn plain_lines(src: &str) -> (Vec<String>, Vec<Spans>) {
        let lines: Vec<String> = src.lines().map(String::from).collect();
        let spans = lines
            .iter()
            .map(|l| vec![(Style::default(), l.replace('\t', "    "))])
            .collect();
        (lines, spans)
    }

    #[test]
    fn diamond_and_loop() {
        let (lines, spans) = plain_lines(
            "f:
    test edi, edi
    je .else
    mov eax, 1
    jmp .done
.else:
    mov eax, 2
.done:
    dec ecx
    jnz .done
    ret",
        );
        let a = analyze(&lines, None);
        let f = &a.functions[0];
        assert_eq!(f.blocks.len(), 5);
        let rows = render(f, &spans[f.first_line..], &FlowStyles::plain(), false, 200).unwrap();
        let text = rows.join("\n");
        // every block is drawn, with arrows into the targets
        for needle in [
            "test edi, edi",
            "mov eax, 1",
            "mov eax, 2",
            "jnz .done",
            "▼",
        ] {
            assert!(text.contains(needle), "missing {needle}:\n{text}");
        }
        // the loop's back edge runs up a lane on the right
        assert!(text.contains('┐') || text.contains('┘'));
    }

    #[test]
    fn placement_keeps_order_and_gaps() {
        let x = place_in_order(&[0.0, 0.0, 0.0], &[4.0, 4.0, 4.0]);
        assert!(x[1] - x[0] >= 4.0 + GAP - 1e-9);
        assert!(x[2] - x[1] >= 4.0 + GAP - 1e-9);
        assert!((x[0] + x[2] + 4.0) / 2.0 - 2.0 < 1e-9);
    }
}
