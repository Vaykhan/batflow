//! Builds per-function control flow graphs from parsed lines.

use std::collections::{HashMap, HashSet};

use super::arch::{self, Arch, Class, FlowKind};
use super::parse::{Line, Parser, Section};

/// How control reaches a successor block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdgeKind {
    /// The branch of a conditional jump that is taken.
    Taken,
    /// The fall-through of a conditional jump.
    NotTaken,
    /// An unconditional jump.
    Jump,
    /// Plain fall-through into a block that starts at a jump target.
    Fall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edge {
    pub to: usize,
    pub kind: EdgeKind,
}

/// Where control goes when it leaves the function's graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Exit {
    Return,
    /// The target is computed at run time.
    Indirect,
    /// A jump to code outside this function (a tail call).
    External(String),
    /// A call to a function that never returns.
    NoReturn(String),
    /// `ud2`, `hlt`, `udf` and friends.
    Stop,
    /// The last instruction is not a jump or return: execution runs into
    /// whatever follows.
    FallsOff,
}

#[derive(Debug, Clone)]
pub(crate) struct Block {
    /// First and last line (inclusive) of the block in the input.
    pub first_line: usize,
    pub last_line: usize,
    pub edges: Vec<Edge>,
    pub exits: Vec<Exit>,
}

#[derive(Debug, Clone)]
pub(crate) struct Function {
    pub name: String,
    pub first_line: usize,
    /// The last line of the last block.
    pub last_line: usize,
    pub blocks: Vec<Block>,
}

/// A resolved jump between two lines of the same function, for the gutter view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineJump {
    pub from: usize,
    pub to: usize,
    pub conditional: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Analysis {
    pub arch: Arch,
    pub functions: Vec<Function>,
    pub jumps: Vec<LineJump>,
    /// Number of instruction lines and how many of them have a known mnemonic.
    pub instructions: usize,
    pub known_instructions: usize,
    /// Lines with any content, and how many of them parsed as assembly.
    pub content_lines: usize,
    pub recognized_lines: usize,
    /// Per line: byte range of a raw instruction bytes column.
    pub bytes_columns: Vec<Option<(usize, usize)>>,
    /// Per line: left out of graph boxes (directives, data).
    pub graph_hidden: Vec<bool>,
}

impl Analysis {
    /// Whether the input is convincingly assembly, for inputs whose syntax was
    /// not detected as assembly.
    pub(crate) fn looks_like_assembly(&self) -> bool {
        self.instructions >= 3
            && self.known_instructions * 10 >= self.instructions * 8
            && self.recognized_lines * 10 >= self.content_lines * 7
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Line(usize),
    External(String),
    Indirect,
}

pub(crate) fn analyze(lines: &[String], arch: Option<Arch>) -> Analysis {
    let arch = arch.unwrap_or_else(|| arch::detect(lines));
    let mut parser = Parser::default();
    let parsed: Vec<Line> = lines.iter().map(|l| parser.parse(l, arch)).collect();
    let bytes_columns = parsed.iter().map(|l| l.bytes_column).collect();
    let builder = Builder::new(arch, parsed, parser.listing);
    let graph_hidden = builder
        .lines
        .iter()
        .zip(&builder.sections)
        .map(|(l, s)| {
            (l.directive && l.func_start.is_none() && l.labels.is_empty())
                || l.listing_header
                || l.section.is_some()
                || (*s == Section::Data && l.insn.is_none())
        })
        .collect();
    let mut analysis = builder.build();
    analysis.bytes_columns = bytes_columns;
    analysis.graph_hidden = graph_hidden;
    analysis
}

struct Builder {
    arch: Arch,
    lines: Vec<Line>,
    listing: bool,
    classes: Vec<Option<Class>>,
    labels: HashMap<String, usize>,
    numeric_labels: Vec<(String, usize)>,
    /// The enclosing non-local label of each line, for NASM `.local` labels.
    scopes: Vec<Option<String>>,
    addresses: HashMap<u64, usize>,
    sections: Vec<Section>,
}

impl Builder {
    fn new(arch: Arch, lines: Vec<Line>, listing: bool) -> Builder {
        let mut labels = HashMap::new();
        let mut numeric_labels = Vec::new();
        let mut scopes = Vec::with_capacity(lines.len());
        let mut addresses = HashMap::new();
        let mut sections = Vec::with_capacity(lines.len());
        let mut scope: Option<String> = None;
        let mut section = Section::Code;

        for (i, line) in lines.iter().enumerate() {
            if let Some(s) = line.section {
                section = s;
            }
            sections.push(section);
            for label in &line.labels {
                if label.chars().all(|c| c.is_ascii_digit()) {
                    numeric_labels.push((label.clone(), i));
                    continue;
                }
                if label.starts_with('.') && !label.starts_with(".L") {
                    if let Some(s) = &scope {
                        labels.entry(format!("{s}{label}")).or_insert(i);
                    }
                } else {
                    scope = Some(label.clone());
                }
                labels.entry(label.clone()).or_insert(i);
            }
            scopes.push(scope.clone());
            if let (Some(addr), Some(_)) = (line.address, &line.insn) {
                addresses.entry(addr).or_insert(i);
            }
        }

        let classes = lines
            .iter()
            .map(|l| {
                l.insn
                    .as_ref()
                    .map(|insn| arch::classify(arch, &insn.mnemonic, &insn.operands))
            })
            .collect();

        Builder {
            arch,
            lines,
            listing,
            classes,
            labels,
            numeric_labels,
            scopes,
            addresses,
            sections,
        }
    }

    fn build(self) -> Analysis {
        let mut instructions = 0;
        let mut known_instructions = 0;
        let mut content_lines = 0;
        let mut recognized_lines = 0;
        for line in &self.lines {
            if !line.blank {
                content_lines += 1;
                if line.recognized {
                    recognized_lines += 1;
                }
            }
            if let Some(insn) = &line.insn {
                instructions += 1;
                if arch::is_known_mnemonic(self.arch, &insn.mnemonic) {
                    known_instructions += 1;
                }
            }
        }

        let ranges = self.function_ranges();
        let mut functions = Vec::new();
        let mut jumps = Vec::new();
        for (name, start, end) in ranges {
            if let Some(f) = self.build_function(name, start, end, &mut jumps) {
                functions.push(f);
            }
        }

        Analysis {
            arch: self.arch,
            functions,
            jumps,
            instructions,
            known_instructions,
            content_lines,
            recognized_lines,
            bytes_columns: Vec::new(),
            graph_hidden: Vec::new(),
        }
    }

    fn is_code_insn(&self, i: usize) -> bool {
        self.lines[i].insn.is_some() && self.sections[i] == Section::Code
    }

    /// The operand naming the target of a jump or call.
    fn target_operand(&self, i: usize) -> Option<&str> {
        let ops = self.lines[i].insn.as_ref()?.operands.as_str();
        last_operand(ops)
    }

    fn resolve(&self, i: usize) -> Target {
        let Some(class) = self.classes[i] else {
            return Target::Indirect;
        };
        if class.forced_indirect {
            return Target::Indirect;
        }
        let Some(raw) = self.target_operand(i) else {
            return Target::Indirect;
        };

        let mut t = raw.trim();
        // Size and distance keywords: `jmp short loc_1`, `jmp near ptr x`.
        loop {
            let lower = t.to_ascii_lowercase();
            let stripped = [
                "short ", "near ", "far ", "ptr ", "rel ", "qword ", "dword ", "word ",
            ]
            .iter()
            .find(|k| lower.starts_with(*k))
            .map(|k| t[k.len()..].trim_start());
            match stripped {
                Some(s) => t = s,
                None => break,
            }
        }

        if t.is_empty() || t.starts_with(['*', '%']) || t.contains(['[', '(']) {
            return Target::Indirect;
        }
        if arch::is_register(self.arch, t) {
            return Target::Indirect;
        }
        if let Some(name) = t.strip_prefix('#') {
            // ARM immediates are never branch targets; treat as a name.
            t = name;
        }

        if self.listing {
            let (num, rest) = t.split_at(
                t.find(|c: char| c.is_whitespace() || c == '<')
                    .unwrap_or(t.len()),
            );
            let num = num.trim_start_matches("0x");
            if let Ok(addr) = u64::from_str_radix(num, 16) {
                if !num.is_empty() {
                    if let Some(&line) = self.addresses.get(&addr) {
                        return Target::Line(line);
                    }
                    let name = rest
                        .trim()
                        .trim_start_matches('<')
                        .trim_end_matches('>')
                        .to_string();
                    return Target::External(if name.is_empty() {
                        format!("0x{addr:x}")
                    } else {
                        name
                    });
                }
            }
        }

        if t == "$" || t == "." {
            return Target::Line(i);
        }

        // GAS numeric local labels: `1f`, `2b`
        if let Some(num) = t.strip_suffix(['f', 'b']) {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                let forward = t.ends_with('f');
                let found = if forward {
                    self.numeric_labels.iter().find(|(n, l)| n == num && *l > i)
                } else {
                    self.numeric_labels
                        .iter()
                        .rev()
                        .find(|(n, l)| n == num && *l <= i)
                };
                if let Some(&(_, line)) = found {
                    return Target::Line(line);
                }
            }
        }

        let name = t.split_whitespace().next().unwrap_or(t);
        let name = name
            .strip_suffix("@PLT")
            .or_else(|| name.strip_suffix("@plt"))
            .unwrap_or(name);
        if name.starts_with('.') {
            if let Some(scope) = &self.scopes[i] {
                if let Some(&line) = self.labels.get(&format!("{scope}{name}")) {
                    return Target::Line(line);
                }
            }
        }
        if let Some(&line) = self.labels.get(name) {
            return Target::Line(line);
        }
        Target::External(name.to_string())
    }

    /// Finds where functions start and end: `(name, first line, end line exclusive)`.
    fn function_ranges(&self) -> Vec<(String, usize, usize)> {
        let n = self.lines.len();
        let mut starts: Vec<(usize, String)> = Vec::new();

        let explicit: Vec<(usize, String)> = self
            .lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| l.func_start.clone().map(|name| (i, name)))
            .collect();

        if !explicit.is_empty() {
            starts = explicit;
            // Stripped binaries: every call target starts a function, as in IDA.
            for i in 0..n {
                if self.classes[i].is_some_and(|c| c.kind == FlowKind::Call) {
                    if let Target::Line(t) = self.resolve(i) {
                        if self.is_code_insn(t) {
                            let name = match (self.symbol_in_operand(i), self.lines[t].address) {
                                (Some(sym), _) if !sym.contains('+') => sym,
                                (_, Some(addr)) => format!("sub_{addr:x}"),
                                _ => format!("sub_line_{}", t + 1),
                            };
                            starts.push((t, name));
                        }
                    }
                }
            }
            starts.sort_by_key(|&(line, _)| line);
            starts.dedup_by_key(|(line, _)| *line);
        } else {
            let mut names: HashSet<String> = HashSet::new();
            let mut last_label: Option<String> = None;
            for (i, line) in self.lines.iter().enumerate() {
                names.extend(line.declared_functions.iter().cloned());
                names.extend(line.globals.iter().cloned());
                if let Some(l) = line.labels.last() {
                    last_label = Some(l.clone());
                }
                if line.cfi_start {
                    if let Some(l) = &last_label {
                        names.insert(l.clone());
                    }
                }
                if let Some(c) = self.classes[i] {
                    if c.kind == FlowKind::Call {
                        if let Target::Line(t) = self.resolve(i) {
                            names.extend(self.lines[t].labels.iter().cloned());
                        }
                    }
                }
            }
            for (i, line) in self.lines.iter().enumerate() {
                if self.sections[i] != Section::Code {
                    continue;
                }
                if let Some(label) = line
                    .labels
                    .iter()
                    .find(|l| names.contains(*l) && !is_local_label(l))
                {
                    starts.push((i, label.clone()));
                }
            }
        }
        // Several names for one place (`foo:` `_foo:`, a header and a call
        // target): keep the first.
        let mut merged: Vec<(usize, String)> = Vec::new();
        for (i, name) in starts {
            let alias = merged
                .last()
                .is_some_and(|&(prev, _)| !(prev..i).any(|k| self.is_code_insn(k)));
            if !alias {
                merged.push((i, name));
            }
        }
        let mut starts = merged;

        // Instructions before the first function form a function of their own.
        let first_insn = (0..n).find(|&i| self.is_code_insn(i));
        if let Some(first_insn) = first_insn {
            if starts.first().is_none_or(|&(s, _)| s > first_insn) {
                let name = (0..=first_insn)
                    .rev()
                    .find_map(|i| self.lines[i].labels.first().cloned())
                    .unwrap_or_else(|| "code".to_string());
                let line = (0..=first_insn)
                    .rev()
                    .find(|&i| !self.lines[i].labels.is_empty())
                    .unwrap_or(first_insn);
                starts.insert(0, (line, name));
            }
        }

        let mut ranges = Vec::new();
        for (k, (start, name)) in starts.iter().enumerate() {
            let mut end = starts.get(k + 1).map_or(n, |s| s.0);
            if let Some(e) = (*start + 1..end).find(|&i| self.lines[i].func_end) {
                end = e;
            }
            ranges.push((name.clone(), *start, end));
        }
        ranges
    }

    fn build_function(
        &self,
        name: String,
        start: usize,
        end: usize,
        jumps: &mut Vec<LineJump>,
    ) -> Option<Function> {
        let insns: Vec<usize> = (start..end).filter(|&i| self.is_code_insn(i)).collect();
        let &last_insn = insns.last()?;

        // The instruction a target line leads to: itself, or the first
        // instruction after a label line.
        let insn_at = |line: usize| -> Option<usize> {
            if line < start || line >= end {
                return None;
            }
            insns.get(insns.partition_point(|&i| i < line)).copied()
        };

        let targets: Vec<Option<Target>> = insns
            .iter()
            .map(|&i| {
                let c = self.classes[i]?;
                matches!(c.kind, FlowKind::Jump | FlowKind::Call).then(|| self.resolve(i))
            })
            .collect();

        // Jump tables behind indirect jumps: target instruction lines per jump.
        let switch_targets: Vec<Vec<usize>> = insns
            .iter()
            .enumerate()
            .map(|(k, &i)| {
                let c = self.classes[i].unwrap();
                if c.kind != FlowKind::Jump || c.conditional || targets[k] != Some(Target::Indirect)
                {
                    return Vec::new();
                }
                let mut found: Vec<usize> = Vec::new();
                for line in self.jump_table_targets(&insns[..=k], i, end) {
                    if let Some(ti) = insn_at(line) {
                        if !found.contains(&ti) {
                            found.push(ti);
                        }
                    }
                }
                found
            })
            .collect();

        // Leaders
        let mut leaders: HashSet<usize> = HashSet::new();
        leaders.insert(insns[0]);
        for (k, &i) in insns.iter().enumerate() {
            let c = self.classes[i].unwrap();
            let noreturn = c.kind == FlowKind::Call
                && matches!(&targets[k], Some(Target::External(n)) if arch::is_noreturn(n));
            if c.ends_block() || noreturn || (c.kind == FlowKind::Return && c.conditional) {
                if let Some(&next) = insns.get(k + 1) {
                    leaders.insert(next);
                }
            }
            for &ti in &switch_targets[k] {
                leaders.insert(ti);
                jumps.push(LineJump {
                    from: i,
                    to: (start..=ti)
                        .rev()
                        .take_while(|&l| l == ti || self.lines[l].insn.is_none())
                        .find(|&l| !self.lines[l].labels.is_empty())
                        .unwrap_or(ti),
                    conditional: false,
                });
            }
            if c.kind == FlowKind::Jump {
                if let Some(Target::Line(t)) = &targets[k] {
                    if let Some(ti) = insn_at(*t) {
                        leaders.insert(ti);
                        jumps.push(LineJump {
                            from: i,
                            to: *t,
                            conditional: c.conditional,
                        });
                    }
                }
            }
        }

        // Blocks: each runs from the line after the previous block to its last
        // instruction, so labels and comments go with the code they precede.
        let mut block_of_insn: HashMap<usize, usize> = HashMap::new();
        let mut blocks: Vec<Block> = Vec::new();
        let mut block_insns: Vec<Vec<usize>> = Vec::new();
        for (k, &i) in insns.iter().enumerate() {
            if leaders.contains(&i) || k == 0 {
                let first_line = blocks.last().map_or(start, |b| b.last_line + 1);
                blocks.push(Block {
                    first_line,
                    last_line: i,
                    edges: Vec::new(),
                    exits: Vec::new(),
                });
                block_insns.push(Vec::new());
            }
            let b = blocks.len() - 1;
            blocks[b].last_line = i;
            block_insns[b].push(k);
            block_of_insn.insert(i, b);
        }

        for b in 0..blocks.len() {
            let &k = block_insns[b].last().unwrap();
            let i = insns[k];
            let c = self.classes[i].unwrap();
            let next = (b + 1 < blocks.len()).then_some(b + 1);
            let mut edges = Vec::new();
            let mut exits = Vec::new();

            let fall = |kind: EdgeKind, edges: &mut Vec<Edge>, exits: &mut Vec<Exit>| match next {
                Some(n) => edges.push(Edge { to: n, kind }),
                None => exits.push(Exit::FallsOff),
            };

            match c.kind {
                FlowKind::Jump => {
                    let kind = if c.conditional {
                        EdgeKind::Taken
                    } else {
                        EdgeKind::Jump
                    };
                    let switch = &switch_targets[k];
                    if !switch.is_empty() {
                        for ti in switch {
                            if let Some(&tb) = block_of_insn.get(ti) {
                                if !edges.iter().any(|e: &Edge| e.to == tb) {
                                    edges.push(Edge {
                                        to: tb,
                                        kind: EdgeKind::Jump,
                                    });
                                }
                            }
                        }
                        blocks[b].edges = edges;
                        blocks[b].exits = exits;
                        continue;
                    }
                    match targets[k].clone().unwrap_or(Target::Indirect) {
                        Target::Line(t) => match insn_at(t).and_then(|ti| block_of_insn.get(&ti)) {
                            Some(&tb) => edges.push(Edge { to: tb, kind }),
                            None => exits.push(Exit::External(
                                self.symbol_in_operand(i)
                                    .unwrap_or_else(|| self.describe_line(t)),
                            )),
                        },
                        Target::External(name) => exits.push(Exit::External(name)),
                        Target::Indirect => exits.push(Exit::Indirect),
                    }
                    if c.conditional {
                        fall(EdgeKind::NotTaken, &mut edges, &mut exits);
                    }
                }
                FlowKind::Return => {
                    exits.push(Exit::Return);
                    if c.conditional {
                        fall(EdgeKind::NotTaken, &mut edges, &mut exits);
                    }
                }
                FlowKind::Stop => exits.push(Exit::Stop),
                FlowKind::Call => match &targets[k] {
                    Some(Target::External(n)) if arch::is_noreturn(n) => {
                        exits.push(Exit::NoReturn(n.clone()))
                    }
                    _ => fall(EdgeKind::Fall, &mut edges, &mut exits),
                },
                FlowKind::Normal => {
                    if i == last_insn {
                        exits.push(Exit::FallsOff);
                    } else {
                        fall(EdgeKind::Fall, &mut edges, &mut exits);
                    }
                }
            }
            blocks[b].edges = edges;
            blocks[b].exits = exits;
        }

        // Trailing padding stays inside the function's lines, so the graph
        // view swallows it instead of printing it as stray text.
        let blocks = self.drop_padding(blocks);
        Some(Function {
            name,
            first_line: start,
            last_line: last_insn,
            blocks,
        })
    }

    /// Removes blocks of alignment padding (`nop`, `xchg %ax,%ax`, `int3`)
    /// that nothing jumps to, as IDA does.
    fn drop_padding(&self, blocks: Vec<Block>) -> Vec<Block> {
        let mut referenced = vec![false; blocks.len()];
        referenced[0] = true;
        for b in &blocks {
            for e in &b.edges {
                if e.kind != EdgeKind::Fall || !self.is_padding(b) {
                    referenced[e.to] = true;
                }
            }
        }
        let keep: Vec<bool> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| referenced[i] || !self.is_padding(b))
            .collect();
        if keep.iter().all(|&k| k) {
            return blocks;
        }
        let mut new_index = vec![usize::MAX; blocks.len()];
        let mut next = 0;
        for (i, &k) in keep.iter().enumerate() {
            if k {
                new_index[i] = next;
                next += 1;
            }
        }
        blocks
            .into_iter()
            .enumerate()
            .filter(|&(i, _)| keep[i])
            .map(|(_, mut b)| {
                b.edges.retain(|e| keep[e.to]);
                for e in &mut b.edges {
                    e.to = new_index[e.to];
                }
                b
            })
            .collect()
    }

    fn is_padding(&self, block: &Block) -> bool {
        (block.first_line..=block.last_line)
            .filter_map(|l| self.lines[l].insn.as_ref())
            .all(|insn| {
                let m = insn.mnemonic.as_str();
                m.starts_with("nop")
                    || m == "int3"
                    || m == "hint"
                    || (m.starts_with("xchg") && {
                        let ops = insn.operands.replace(['%', ' '], "");
                        ops == "ax,ax" || ops == "eax,eax"
                    })
                    || (m == "mov" && insn.operands.replace(' ', "") == "r0,r0")
            })
    }

    /// Finds the jump table an indirect jump at line `jump` dispatches through,
    /// and returns the lines of the labels in it. `before` are the function's
    /// instructions up to and including the jump.
    fn jump_table_targets(&self, before: &[usize], jump: usize, end: usize) -> Vec<usize> {
        let resolve_refs = |refs: &[String], at: usize| -> Vec<usize> {
            refs.iter()
                .filter_map(|r| {
                    if r.starts_with('.') && !r.starts_with(".L") {
                        if let Some(scope) = &self.scopes[at] {
                            if let Some(&l) = self.labels.get(&format!("{scope}{r}")) {
                                return Some(l);
                            }
                        }
                    }
                    self.labels.get(r).copied()
                })
                .collect()
        };
        // Data entries from line `from` on, until something else comes.
        // Data entries from line `from` on, until something else comes. The
        // table's own label may be on the first line; a later label only
        // continues the table if it carries entries too.
        let table_at = |from: usize| -> Vec<usize> {
            let mut out = Vec::new();
            for (l, line) in self.lines.iter().enumerate().skip(from) {
                let first = l == from;
                let has_data = !line.data_refs.is_empty();
                if line.insn.is_some() || (!line.labels.is_empty() && !first && !has_data) {
                    break;
                }
                if has_data {
                    out.extend(resolve_refs(&line.data_refs, l));
                } else if !(line.directive || line.blank || first) {
                    break;
                }
            }
            out
        };

        // A table referenced by the instructions leading up to the jump.
        for &i in before.iter().rev().take(8) {
            let Some(insn) = &self.lines[i].insn else {
                continue;
            };
            for name in super::parse::label_refs(&insn.operands.replace(['[', ']', '(', ')'], ","))
            {
                if let Some(&l) = self.labels.get(&name) {
                    let t = table_at(l);
                    if !t.is_empty() {
                        return t;
                    }
                }
            }
        }
        // A table right after the jump (ARM `ldr pc`, `tbb`, `tbh`).
        let next = jump + 1;
        if next < end {
            let t = table_at(next);
            if !t.is_empty() {
                return t;
            }
        }
        Vec::new()
    }

    /// The symbol a listing prints next to a target address: `<other+0x4>`.
    fn symbol_in_operand(&self, i: usize) -> Option<String> {
        let ops = &self.lines[i].insn.as_ref()?.operands;
        let start = ops.rfind('<')?;
        let end = ops[start..].find('>')? + start;
        let sym = ops[start + 1..end].trim();
        (!sym.is_empty()).then(|| sym.to_string())
    }

    fn describe_line(&self, line: usize) -> String {
        self.lines[line]
            .labels
            .first()
            .cloned()
            .or_else(|| self.lines[line].address.map(|a| format!("0x{a:x}")))
            .unwrap_or_else(|| format!("line {}", line + 1))
    }
}

/// Compiler-generated local labels, which never start a function.
fn is_local_label(name: &str) -> bool {
    name.starts_with(".L")
        || name.starts_with('.')
        || name.chars().all(|c| c.is_ascii_digit())
        || name.starts_with("LBB")
        || name.starts_with("Ltmp")
        || name.starts_with("L_")
        || name.starts_with("$L")
}

/// The last top-level operand: commas inside brackets, braces and angle
/// brackets do not split.
fn last_operand(ops: &str) -> Option<&str> {
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in ops.char_indices() {
        match c {
            '[' | '{' | '(' | '<' => depth += 1,
            ']' | '}' | ')' | '>' => depth -= 1,
            ',' if depth == 0 => start = i + 1,
            _ => {}
        }
    }
    let t = ops[start..].trim();
    (!t.is_empty()).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str) -> Analysis {
        let lines: Vec<String> = src.lines().map(String::from).collect();
        analyze(&lines, None)
    }

    #[test]
    fn nasm_loop() {
        let a = run("global _start
section .text
_start:
    mov ecx, 10
.loop:
    dec ecx
    jnz .loop
    mov eax, 60
    syscall
");
        assert_eq!(a.functions.len(), 1);
        let f = &a.functions[0];
        assert_eq!(f.name, "_start");
        assert_eq!(f.blocks.len(), 3);
        assert_eq!(
            f.blocks[1].edges,
            vec![
                Edge {
                    to: 1,
                    kind: EdgeKind::Taken
                },
                Edge {
                    to: 2,
                    kind: EdgeKind::NotTaken
                }
            ]
        );
        assert_eq!(
            a.jumps,
            vec![LineJump {
                from: 6,
                to: 4,
                conditional: true
            }]
        );
        assert!(a.looks_like_assembly());
    }

    #[test]
    fn gas_att_functions() {
        let a = run("\t.text
\t.globl\tmain
\t.type\tmain, @function
main:
\tpushq\t%rbp
\tcmpl\t$1, %edi
\tjle\t.L2
\tcall\thelper
\tjmp\t.L3
.L2:
\tcall\tabort
.L3:
\tpopq\t%rbp
\tret
helper:
\tret
");
        assert_eq!(a.functions.len(), 2);
        let f = &a.functions[0];
        assert_eq!(f.name, "main");
        assert_eq!(f.blocks.len(), 4);
        assert_eq!(f.blocks[2].exits, vec![Exit::NoReturn("abort".into())]);
        assert_eq!(f.blocks[3].exits, vec![Exit::Return]);
        assert_eq!(a.functions[1].name, "helper");
    }

    #[test]
    fn objdump_addresses() {
        let a = run("
a.out:     file format elf64-x86-64

Disassembly of section .text:

0000000000001139 <main>:
    1139:\t55                   \tpush   %rbp
    113a:\t85 ff                \ttest   %edi,%edi
    113c:\t74 03                \tje     1141 <main+0x8>
    113e:\t31 c0                \txor    %eax,%eax
    1140:\tc3                   \tret
    1141:\te9 00 00 00 00       \tjmp    1146 <other>

0000000000001146 <other>:
    1146:\tc3                   \tret
");
        assert_eq!(a.arch, Arch::X86);
        assert_eq!(a.functions.len(), 2);
        let f = &a.functions[0];
        assert_eq!(f.blocks.len(), 3);
        assert_eq!(f.blocks[2].exits, vec![Exit::External("other".into())]);
        assert!(a.looks_like_assembly());
    }

    #[test]
    fn arm64_source() {
        let a = run("\t.arch armv8-a
\t.globl f
f:
\tcbz\tx0, 1f
\tmov\tx1, #0
0:\tadd\tx1, x1, x0
\tsubs\tx0, x0, #1
\tb.ne\t0b
1:\tret
");
        assert_eq!(a.arch, Arch::Arm64);
        let f = &a.functions[0];
        assert_eq!(f.blocks.len(), 4);
        assert_eq!(
            f.blocks[0].edges[0],
            Edge {
                to: 3,
                kind: EdgeKind::Taken
            }
        );
        assert_eq!(
            f.blocks[2].edges[0],
            Edge {
                to: 2,
                kind: EdgeKind::Taken
            }
        );
    }

    #[test]
    fn switch_table() {
        let a = run("\t.globl\tsw
\t.type\tsw, @function
sw:
.LFB0:
\t.cfi_startproc
\tcmpl\t$2, %edi
\tja\t.L2
\tleaq\t.L4(%rip), %rdx
\tmovslq\t(%rdx,%rdi,4), %rax
\taddq\t%rdx, %rax
\tjmp\t*%rax
\t.section\t.rodata
.L4:
\t.long\t.L6-.L4
\t.long\t.L5-.L4
\t.long\t.L6-.L4
\t.text
.L5:
\tmovl\t$1, %eax
\tret
.L6:
\tmovl\t$2, %eax
\tret
.L2:
\tud2
");
        assert_eq!(a.functions.len(), 1);
        let f = &a.functions[0];
        assert_eq!(f.name, "sw");
        assert_eq!(f.blocks.len(), 5);
        let targets: Vec<usize> = f.blocks[1].edges.iter().map(|e| e.to).collect();
        assert_eq!(targets, vec![3, 2]);
        assert!(f.blocks[1].exits.is_empty());
    }

    #[test]
    fn prose_is_not_assembly() {
        let a = run("This is a README.
It has several lines of text.
None of them are instructions, even if they look like words.
Install it with cargo.
");
        assert!(!a.looks_like_assembly());
    }
}
