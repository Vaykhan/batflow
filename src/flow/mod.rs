//! Control flow views for assembly: jump arrows in a gutter, or per-function
//! graphs of basic blocks.
//!
//! The input is read ahead and analysed before printing starts. x86 (Intel
//! and AT&T syntax), 32-bit ARM and AArch64 are supported, both as assembler
//! source and as disassembler output (objdump, llvm-objdump, gdb, IDA text).

mod arch;
mod canvas;
mod cfg;
mod graph;
mod gutter;
mod parse;

use nu_ansi_term::Color::{Cyan, Green, Red, Yellow};
use nu_ansi_term::Style;

pub(crate) use cfg::Analysis;
pub(crate) use graph::Spans;
pub(crate) use gutter::Gutter;

/// When and how to show control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowMode {
    /// Jump arrows in a gutter for inputs that are detected as assembly.
    #[default]
    Auto,
    /// Jump arrows in a gutter, for any input that parses as assembly.
    Gutter,
    /// One graph of basic blocks per function.
    Graph,
    /// Plain output.
    Never,
}

impl FlowMode {
    pub fn is_explicit(self) -> bool {
        matches!(self, FlowMode::Gutter | FlowMode::Graph)
    }
}

/// Colours of the flow view.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FlowStyles {
    /// The taken branch of a conditional jump.
    pub taken: Style,
    /// The fall-through of a conditional jump.
    pub not_taken: Style,
    /// Unconditional jumps and fall-through.
    pub jump: Style,
    pub border: Style,
    pub title: Style,
    /// Notes on how a block exits.
    pub note: Style,
}

impl FlowStyles {
    pub(crate) fn plain() -> FlowStyles {
        FlowStyles {
            taken: Style::default(),
            not_taken: Style::default(),
            jump: Style::default(),
            border: Style::default(),
            title: Style::default(),
            note: Style::default(),
        }
    }

    pub(crate) fn colored(border: Style) -> FlowStyles {
        FlowStyles {
            taken: Green.normal(),
            not_taken: Red.normal(),
            jump: Cyan.normal(),
            border,
            title: Style::new().bold(),
            note: Yellow.normal(),
        }
    }
}

/// Syntax names that mark an input as assembly.
pub(crate) fn is_assembly_syntax(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("assembly") || lower.contains("asm") || lower.contains("nasm")
}

/// Analyses decoded input lines. `trusted` inputs were already identified as
/// assembly (by file name or syntax); others must look convincingly like it.
pub(crate) fn analyze(lines: &[String], trusted: bool) -> Option<Analysis> {
    let analysis = cfg::analyze(lines, None);
    let ok = if trusted {
        analysis.instructions > 0
    } else {
        analysis.looks_like_assembly()
    };
    ok.then_some(analysis)
}

/// A quick check on the first lines of an input whose syntax is unknown.
pub(crate) fn sniff(lines: &[String]) -> bool {
    let a = cfg::analyze(lines, None);
    a.looks_like_assembly()
}

pub(crate) fn build_gutter(
    analysis: &Analysis,
    line_count: usize,
    styles: &FlowStyles,
    colored: bool,
) -> Option<Gutter> {
    gutter::build(&analysis.jumps, line_count, styles, colored)
}

/// Functions with more blocks than this are printed as text: their graphs
/// would be too large to read in a terminal.
const MAX_GRAPH_BLOCKS: usize = 400;

/// State of the graph view while lines are printed.
pub(crate) struct GraphView {
    analysis: Analysis,
    /// Notes to print before the first line of functions shown as text.
    notes: std::collections::HashMap<usize, String>,
    /// Function index for each input line inside a function.
    function_of_line: Vec<Option<usize>>,
    /// Highlighted lines of the function being collected.
    pending: Vec<Spans>,
    pending_in_range: bool,
    current: Option<usize>,
}

/// A function's rendering in the graph view.
pub(crate) enum Rendered {
    /// Rows to print: a title, then the graph.
    Graph(Vec<String>),
    /// The graph would be too large: print the function's lines as text.
    Text {
        note: String,
        first_line: usize,
        lines: Vec<Spans>,
    },
}

/// What the printer should do with a line in graph mode.
pub(crate) enum GraphStep {
    /// Print the line normally: it is outside every function.
    Print,
    /// The line was collected into a function's graph.
    Collected,
    /// The function is complete: print these rows.
    Render(usize),
}

impl GraphView {
    pub(crate) fn new(analysis: Analysis, line_count: usize) -> GraphView {
        let mut function_of_line = vec![None; line_count];
        let mut notes = std::collections::HashMap::new();
        for (fi, f) in analysis.functions.iter().enumerate() {
            if f.blocks.len() > MAX_GRAPH_BLOCKS {
                notes.insert(
                    f.first_line,
                    format!(
                        "{}  ({} blocks: too large for a graph, shown as text)",
                        f.name,
                        f.blocks.len()
                    ),
                );
                continue;
            }
            for slot in function_of_line
                .iter_mut()
                .take(f.last_line + 1)
                .skip(f.first_line)
            {
                *slot = Some(fi);
            }
        }
        GraphView {
            analysis,
            notes,
            function_of_line,
            pending: Vec::new(),
            pending_in_range: false,
            current: None,
        }
    }

    /// Byte range of the raw bytes column of input line `row`, which the graph leaves out.
    pub(crate) fn bytes_column(&self, row: usize) -> Option<(usize, usize)> {
        self.analysis.bytes_columns.get(row).copied().flatten()
    }

    /// A note to print before input line `row`.
    pub(crate) fn note_at(&self, row: usize) -> Option<&str> {
        self.notes.get(&row).map(String::as_str)
    }

    pub(crate) fn in_function(&self, row: usize) -> bool {
        self.function_of_line.get(row).copied().flatten().is_some()
    }

    /// Feeds input line `row` (0-based) with its highlighted text.
    pub(crate) fn step(&mut self, row: usize, in_range: bool, spans: Spans) -> GraphStep {
        let Some(fi) = self.function_of_line.get(row).copied().flatten() else {
            return GraphStep::Print;
        };
        if self.current != Some(fi) {
            self.pending.clear();
            self.pending_in_range = false;
            self.current = Some(fi);
        }
        self.pending.push(spans);
        self.pending_in_range |= in_range;
        if row == self.analysis.functions[fi].last_line {
            GraphStep::Render(fi)
        } else {
            GraphStep::Collected
        }
    }

    /// The function still being collected when input ended early.
    pub(crate) fn unfinished(&self) -> Option<usize> {
        let fi = self.current?;
        let f = &self.analysis.functions[fi];
        let done = self.pending.len() > f.last_line - f.first_line;
        (!done && !self.pending.is_empty()).then_some(fi)
    }

    /// Draws function `fi` from the collected lines: a title row followed by the graph.
    pub(crate) fn render(
        &mut self,
        fi: usize,
        styles: &FlowStyles,
        colored: bool,
        width: usize,
    ) -> Rendered {
        let lines = std::mem::take(&mut self.pending);
        self.current = None;
        if !std::mem::take(&mut self.pending_in_range) {
            return Rendered::Graph(Vec::new());
        }
        let mut f = self.analysis.functions[fi].clone();
        // Input cut short (line ranges): keep the blocks that were read.
        let have = f.first_line + lines.len();
        f.blocks.retain(|b| b.last_line < have);
        let count = f.blocks.len();
        for b in &mut f.blocks {
            b.edges.retain(|e| e.to < count);
        }
        if f.blocks.is_empty() {
            return Rendered::Graph(Vec::new());
        }
        let blocks = f.blocks.len();
        let edges: usize = f.blocks.iter().map(|b| b.edges.len()).sum();
        let title = format!(
            "{}  ({} block{}, {} edge{})",
            f.name,
            blocks,
            if blocks == 1 { "" } else { "s" },
            edges,
            if edges == 1 { "" } else { "s" }
        );
        let mut rows = vec![if colored {
            styles.title.paint(title).to_string()
        } else {
            title
        }];
        // Directives and data stay out of the boxes.
        let shown: Vec<Spans> = lines
            .iter()
            .enumerate()
            .map(|(i, spans)| {
                let hidden = self
                    .analysis
                    .graph_hidden
                    .get(f.first_line + i)
                    .copied()
                    .unwrap_or(false);
                if hidden {
                    Vec::new()
                } else {
                    spans.clone()
                }
            })
            .collect();
        match graph::render(&f, &shown, styles, colored, width) {
            Some(graph) => {
                rows.extend(graph);
                Rendered::Graph(rows)
            }
            None => Rendered::Text {
                note: format!(
                    "{}  ({blocks} blocks: too large for a graph, shown as text)",
                    f.name
                ),
                first_line: f.first_line,
                lines,
            },
        }
    }
}
