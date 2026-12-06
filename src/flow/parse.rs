//! Parses assembly source and disassembler listings line by line.
//!
//! Understood formats:
//! - assembler source: GAS (AT&T and Intel syntax), NASM/YASM, MASM, ARM and AArch64 GAS
//! - GNU and LLVM `objdump -d` output, with or without raw instruction bytes
//! - gdb `disassemble` output (with or without `/r`)
//! - IDA-style text listings (`.text:00401000  push rbp`)

use super::arch::Arch;

/// One instruction: its mnemonic in lower case with prefixes removed, and the
/// operand text with comments removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Insn {
    pub mnemonic: String,
    pub operands: String,
}

/// Which kind of section a line is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Code,
    Data,
}

/// Everything the flow analysis needs to know about one line.
#[derive(Debug, Clone, Default)]
pub(crate) struct Line {
    /// Labels defined on this line.
    pub labels: Vec<String>,
    /// The address of the instruction, in listings.
    pub address: Option<u64>,
    pub insn: Option<Insn>,
    /// A function starts here (objdump `<name>:`, gdb dump header, `name proc`).
    pub func_start: Option<String>,
    /// A function explicitly ends here (`endp`, end of a gdb dump).
    pub func_end: bool,
    /// Names this line declares as functions (`.type f, @function`, `global f:function`).
    pub declared_functions: Vec<String>,
    /// Names this line exports (`.globl f`, `global f`, `public f`).
    pub globals: Vec<String>,
    /// `.cfi_startproc`: the preceding label is a function.
    pub cfi_start: bool,
    /// `.thumb_func`: the next label is a function.
    pub thumb_func: bool,
    /// A section switch.
    pub section: Option<Section>,
    /// The line was understood as assembly (instruction, label, directive,
    /// listing header) or is blank / a comment.
    pub recognized: bool,
    /// The line holds nothing but whitespace and comments.
    pub blank: bool,
    /// Byte range of the raw instruction bytes column in a listing line,
    /// which the graph view leaves out.
    pub bytes_column: Option<(usize, usize)>,
    /// An assembler directive or data definition: not shown in graph boxes.
    pub directive: bool,
    /// An objdump or gdb function header, which the graph shows as its title.
    pub listing_header: bool,
    /// Labels referenced by a data directive (`.long .L5-.L3`): jump table entries.
    pub data_refs: Vec<String>,
}

/// Parser state that carries across lines.
#[derive(Debug, Default)]
pub(crate) struct Parser {
    in_block_comment: bool,
    /// Set once a line in objdump, gdb or IDA format was seen: jump targets are
    /// then addresses rather than names.
    pub listing: bool,
    /// A `.thumb_func` was seen and the next label is a function.
    pending_thumb_func: bool,
    /// Address of the line being parsed, to turn subslices into offsets.
    base: usize,
}

impl Parser {
    pub(crate) fn parse(&mut self, raw: &str, arch: Arch) -> Line {
        let text = strip_ansi(raw);
        let text = text.trim_end_matches(['\r', '\n']);
        self.base = text.as_ptr() as usize;
        let mut line = Line {
            recognized: true,
            ..Line::default()
        };

        if !self.in_block_comment && self.parse_listing(text, arch, &mut line) {
            return line;
        }

        let code = strip_comments(text, arch, &mut self.in_block_comment);
        parse_source(&code, arch, &mut line);
        if self.pending_thumb_func && !line.labels.is_empty() {
            line.declared_functions.push(line.labels[0].clone());
            self.pending_thumb_func = false;
        }
        if line.thumb_func {
            self.pending_thumb_func = true;
        }
        line
    }

    /// Handles lines in disassembler formats. Returns false for anything else.
    fn parse_listing(&mut self, text: &str, arch: Arch, line: &mut Line) -> bool {
        let trimmed = text.trim();

        // gdb
        if let Some(rest) = trimmed.strip_prefix("Dump of assembler code for function ") {
            let name = rest.trim_end_matches(':').trim();
            let name = name.split_whitespace().next().unwrap_or(name);
            line.func_start = Some(name.to_string());
            line.labels.push(name.to_string());
            line.listing_header = true;
            self.listing = true;
            return true;
        }
        if trimmed.starts_with("End of assembler dump") {
            line.func_end = true;
            return true;
        }

        // objdump banners
        if trimmed.contains("file format ") && !trimmed.starts_with(['.', '#', ';', '/']) {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix("Disassembly of section ") {
            line.section = Some(section_kind(rest.trim_end_matches(':')));
            self.listing = true;
            return true;
        }

        // objdump function header: `0000000000001139 <main>:`
        if let Some((addr, rest)) = split_hex(trimmed) {
            if let Some(name) = rest.strip_prefix(" <").and_then(|r| r.strip_suffix(">:")) {
                line.address = Some(addr);
                line.func_start = Some(name.to_string());
                line.labels.push(name.to_string());
                line.listing_header = true;
                self.listing = true;
                return true;
            }
        }

        // gdb instruction: `=> 0x0000000000401136 <+16>:\tjmp    0x401140 <main+32>`
        let gdb = trimmed.strip_prefix("=>").unwrap_or(trimmed).trim_start();
        if let Some(hex) = gdb.strip_prefix("0x") {
            if let Some((addr, rest)) = split_hex(hex) {
                let rest = match rest.trim_start().strip_prefix('<') {
                    Some(r) => r.split_once('>').map_or("", |(_, after)| after),
                    None => rest,
                };
                if let Some(insn) = rest.strip_prefix(':') {
                    line.address = Some(addr);
                    self.listing = true;
                    self.parse_listing_insn(insn, arch, line);
                    return true;
                }
            }
        }

        // objdump instruction: `    1139:\t55                   \tpush   %rbp`
        if text.starts_with([' ', '\t']) {
            if let Some((addr, rest)) = split_hex(trimmed) {
                if let Some(insn) = rest.strip_prefix(':') {
                    if insn.is_empty() || insn.starts_with([' ', '\t']) {
                        line.address = Some(addr);
                        self.listing = true;
                        self.parse_listing_insn(insn, arch, line);
                        return true;
                    }
                }
            }
        }

        // IDA: `.text:0000000000401000 loc_401000:  mov eax, 1`
        if let Some((segment, rest)) = trimmed.split_once(':') {
            let is_segment = !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                && !segment.chars().next().unwrap().is_ascii_digit();
            if is_segment {
                if let Some((addr, after)) = split_hex(rest) {
                    let digits = rest.len() - after.len();
                    if digits >= 4 && (after.is_empty() || after.starts_with([' ', '\t'])) {
                        line.address = Some(addr);
                        self.listing = true;
                        // The graph view leaves out the `segment:address` prefix.
                        let start = trimmed.as_ptr() as usize - self.base;
                        let end = after.as_ptr() as usize - self.base + after.len().min(1);
                        line.bytes_column = Some((start, end));
                        let code = strip_comments(after, arch, &mut false);
                        parse_source(&code, arch, line);
                        if segment.to_ascii_lowercase().contains("data")
                            || segment.contains("bss")
                            || segment.contains("rodata")
                        {
                            line.insn = None;
                        }
                        return true;
                    }
                }
            }
        }

        false
    }

    fn parse_listing_insn(&mut self, text: &str, arch: Arch, line: &mut Line) {
        let text = text.trim_start();
        // Drop the raw bytes column. GNU objdump separates it with tabs; LLVM
        // and gdb /r put a tab between bytes and the instruction.
        let offset = |s: &str| s.as_ptr() as usize - self.base;
        let insn_text = if text.contains('\t') {
            let fields: Vec<&str> = text.split('\t').collect();
            let first_insn = fields
                .iter()
                .position(|f| !is_hex_bytes(f))
                .unwrap_or(fields.len());
            if first_insn > 0 && first_insn < fields.len() {
                line.bytes_column = Some((offset(fields[0]), offset(fields[first_insn])));
            }
            fields[first_insn..].join(" ")
        } else {
            let rest = strip_leading_bytes(text);
            if rest.len() < text.len() {
                line.bytes_column = Some((offset(text), offset(rest)));
            }
            rest.to_string()
        };

        let code = strip_comments(&insn_text, arch, &mut false);
        let code = code.trim();
        // `...` marks skipped zeroes; `.word`, `.inst` and `(bad)` are data.
        if code.is_empty() || code.starts_with('.') || code.starts_with('(') || code == "..." {
            line.blank = code.is_empty();
            return;
        }
        line.insn = parse_insn(code);
    }
}

/// Splits a leading run of hex digits off `s`.
fn split_hex(s: &str) -> Option<(u64, &str)> {
    let end = s
        .char_indices()
        .find(|(_, c)| !c.is_ascii_hexdigit())
        .map_or(s.len(), |(i, _)| i);
    if end == 0 || end > 16 {
        return None;
    }
    u64::from_str_radix(&s[..end], 16)
        .ok()
        .map(|a| (a, &s[end..]))
}

/// Whether a field consists of raw instruction bytes like `48 89 e5` or `eb000002`.
fn is_hex_bytes(field: &str) -> bool {
    let field = field.trim();
    !field.is_empty()
        && field.split(' ').filter(|w| !w.is_empty()).all(|w| {
            (w.len() == 2 || w.len() == 4 || w.len() == 8)
                && w.chars().all(|c| c.is_ascii_hexdigit())
        })
}

/// Removes a raw bytes column that is separated from the instruction by spaces only.
fn strip_leading_bytes(text: &str) -> &str {
    let mut rest = text;
    let mut stripped = false;
    loop {
        let word_end = rest.find(' ').unwrap_or(rest.len());
        let word = &rest[..word_end];
        let after = &rest[word_end..];
        // Bytes are followed by a single space between bytes and by a wide gap
        // before the instruction, which tells `add` (a mnemonic) from `ad` (a byte).
        if (word.len() == 2 || word.len() == 8)
            && word.chars().all(|c| c.is_ascii_hexdigit())
            && after.starts_with(' ')
        {
            rest = after.trim_start_matches(' ');
            stripped = true;
            if after.starts_with("  ") {
                break;
            }
        } else {
            break;
        }
    }
    if stripped {
        rest
    } else {
        text
    }
}

fn strip_ansi(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\x1b') {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out.into()
}

/// Removes comments, keeping string literals intact.
pub(crate) fn strip_comments(text: &str, arch: Arch, in_block: &mut bool) -> String {
    let bytes: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        if *in_block {
            if c == '*' && next == Some('/') {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(n) = next {
                    out.push(n);
                    i += 1;
                }
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '/' if next == Some('*') => {
                *in_block = true;
                i += 1;
            }
            '/' if next == Some('/') => break,
            ';' => break,
            '#' if arch == Arch::X86 => break,
            '@' if arch == Arch::Arm32 && (i == 0 || bytes[i - 1].is_whitespace()) => break,
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '?' | '@')
}

fn section_kind(name: &str) -> Section {
    let name = name.trim().trim_matches('"').to_ascii_lowercase();
    let name = name.split([',', ' ', '\t']).next().unwrap_or("");
    let code = (name.contains("text")
        || name.contains("init")
        || name.contains("fini")
        || name.contains("plt")
        || name.contains("code"))
        && !name.contains("array")
        && !name.contains("got");
    if code {
        Section::Code
    } else {
        Section::Data
    }
}

const PREFIXES: &[&str] = &[
    "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "data16", "data32",
    "addr16", "addr32", "rex", "rex.w", "rex64", "cs", "ds", "es", "fs", "gs", "ss", "xacquire",
    "xrelease", "{disp8}", "{disp32}", "{vex}", "{vex2}", "{vex3}", "{evex}", "{load}", "{store}",
];

/// NASM, MASM and other keywords that start a line but are not instructions.
const KEYWORDS: &[&str] = &[
    "section",
    "segment",
    "global",
    "globl",
    "extern",
    "extrn",
    "externdef",
    "public",
    "bits",
    "default",
    "align",
    "alignb",
    "org",
    "cpu",
    "db",
    "dw",
    "dd",
    "dq",
    "dt",
    "do",
    "dy",
    "dz",
    "resb",
    "resw",
    "resd",
    "resq",
    "rest",
    "reso",
    "resy",
    "resz",
    "incbin",
    "equ",
    "times",
    "struc",
    "endstruc",
    "istruc",
    "iend",
    "at",
    "use16",
    "use32",
    "use64",
    "include",
    "includelib",
    "assume",
    "end",
    "option",
    "macro",
    "endm",
    "ends",
    "proto",
    "title",
    "byte",
    "word",
    "dword",
    "qword",
    "tbyte",
    "real4",
    "real8",
    "even",
    "label",
    "common",
    "static",
    "absolute",
    "warning",
    "sectalign",
    "endp",
];

/// Second words that make the first word a name being defined, not a mnemonic.
const DEFINERS: &[&str] = &[
    "db", "dw", "dd", "dq", "dt", "do", "dy", "dz", "resb", "resw", "resd", "resq", "equ", "=",
    "label", "struc", "struct", "ends", "segment", "macro", "byte", "word", "dword", "qword",
    "tbyte", "real4", "real8", "times", "record", "typedef", "textequ", "proto",
];

fn parse_source(code: &str, _arch: Arch, line: &mut Line) {
    let mut rest = code.trim();

    // Labels: `name:`, `name::`, `1:`, several on one line.
    loop {
        let end = rest
            .char_indices()
            .find(|&(_, c)| !is_label_char(c))
            .map_or(rest.len(), |(i, _)| i);
        if end > 0 && rest[end..].starts_with(':') {
            let name = &rest[..end];
            line.labels.push(name.to_string());
            rest = rest[end..].trim_start_matches(':').trim_start();
        } else {
            break;
        }
    }

    if rest.is_empty() {
        line.blank = line.labels.is_empty();
        return;
    }

    let mut words = rest.split_whitespace();
    let first = words.next().unwrap_or("");
    let first_lower = first.to_ascii_lowercase();
    let second_lower = words
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let args = rest[first.len()..].trim();

    // GAS directives
    if let Some(directive) = first_lower.strip_prefix('.') {
        line.directive = true;
        parse_directive(directive, args, line);
        return;
    }
    // NASM preprocessor and `[bits 64]`, `[section .text]`
    if first.starts_with('%') {
        line.directive = true;
        return;
    }
    if let Some(inner) = rest.strip_prefix('[') {
        line.directive = true;
        let inner = inner.trim_end_matches(']').trim();
        let mut w = inner.split_whitespace();
        if w.next()
            .is_some_and(|k| k.eq_ignore_ascii_case("section") || k.eq_ignore_ascii_case("segment"))
        {
            line.section = w.next().map(section_kind);
        }
        return;
    }

    // MASM `name proc` / `name endp`, data definitions `msg db "hi", 0`
    match second_lower.as_str() {
        "proc" => {
            line.func_start = Some(first.to_string());
            line.labels.push(first.to_string());
            return;
        }
        "endp" => {
            line.func_end = true;
            return;
        }
        "segment" => {
            line.directive = true;
            line.section = Some(section_kind(first));
            return;
        }
        s if DEFINERS.contains(&s) => {
            line.directive = true;
            line.labels.push(first.to_string());
            if matches!(s, "dd" | "dq" | "dw") {
                let data = rest[first.len()..].trim_start()[s.len()..].trim();
                line.data_refs = label_refs(data);
            }
            return;
        }
        _ => {}
    }

    if KEYWORDS.contains(&first_lower.as_str()) {
        line.directive = true;
        match first_lower.as_str() {
            "dd" | "dq" | "dw" => line.data_refs = label_refs(args),
            "section" | "segment" => line.section = Some(section_kind(args)),
            "global" | "globl" | "public" => {
                for name in args.split(',') {
                    let name = name.trim();
                    if let Some(name) = name.strip_suffix(":function") {
                        line.declared_functions.push(name.trim().to_string());
                    } else if let Some((name, kind)) = name.split_once(':') {
                        if kind.trim().eq_ignore_ascii_case("function") {
                            line.declared_functions.push(name.trim().to_string());
                        } else {
                            line.globals.push(name.trim().to_string());
                        }
                    } else if !name.is_empty() {
                        line.globals
                            .push(name.split_whitespace().next().unwrap().to_string());
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // MASM `invoke Func, args` is a call.
    if first_lower == "invoke" {
        let target = args.split(',').next().unwrap_or("").trim();
        line.insn = Some(Insn {
            mnemonic: "call".into(),
            operands: target.to_string(),
        });
        return;
    }

    match parse_insn(rest) {
        Some(insn) => line.insn = Some(insn),
        None => line.recognized = false,
    }
}

fn parse_directive(directive: &str, args: &str, line: &mut Line) {
    let first_arg = args
        .split(|c: char| c == ',' || c.is_whitespace())
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    match directive {
        "globl" | "global" => line.globals.push(first_arg),
        "type" => {
            let lower = args.to_ascii_lowercase();
            if lower.contains("function") || lower.contains("stt_func") {
                line.declared_functions.push(first_arg);
            }
        }
        "func" | "ent" | "proc" => line.declared_functions.push(first_arg),
        "thumb_func" => line.thumb_func = true,
        "cfi_startproc" => line.cfi_start = true,
        "text" | "code" | "init" | "fini" => line.section = Some(Section::Code),
        "data" | "bss" | "rodata" | "const" | "const_data" | "cstring" => {
            line.section = Some(Section::Data)
        }
        "section" | "pushsection" => line.section = Some(section_kind(args)),
        "long" | "quad" | "word" | "int" | "4byte" | "8byte" | "xword" | "dword" | "short"
        | "hword" | "2byte" | "byte" | "value" | "inst" => line.data_refs = label_refs(args),
        _ => {}
    }
}

/// Label-like names in an expression or operand list: `.L5-.L3`, `(.LBB2_2-.LBB2_0)>>2`,
/// `:lo12:.LJTI0_0`. Each comma-separated item yields its first name.
pub(crate) fn label_refs(text: &str) -> Vec<String> {
    text.split(',')
        .filter_map(|item| {
            item.split(|c: char| !is_label_char(c))
                .find(|w| {
                    w.chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
                        && *w != "."
                })
                .map(str::to_string)
        })
        .collect()
}

/// Parses `mnemonic operands`, dropping instruction prefixes.
fn parse_insn(text: &str) -> Option<Insn> {
    let mut rest = text.trim();
    loop {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = rest[..end].to_ascii_lowercase();
        if PREFIXES.contains(&word.as_str()) && end < rest.len() {
            rest = rest[end..].trim_start();
            continue;
        }
        let valid = word.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ',' | '_'));
        if !valid {
            return None;
        }
        return Some(Insn {
            mnemonic: word,
            operands: rest[end..].trim().to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str, arch: Arch) -> Line {
        Parser::default().parse(s, arch)
    }

    fn insn(s: &str, arch: Arch) -> (String, String) {
        let i = parse(s, arch).insn.expect("an instruction");
        (i.mnemonic, i.operands)
    }

    #[test]
    fn source_lines() {
        let l = parse("loop:   mov eax, [rbx] ; load", Arch::X86);
        assert_eq!(l.labels, vec!["loop"]);
        assert_eq!(l.insn.unwrap().mnemonic, "mov");
        assert_eq!(
            insn("\tjne\t.L3  # comment", Arch::X86),
            ("jne".into(), ".L3".into())
        );
        assert_eq!(insn("  rep stosb", Arch::X86).0, "stosb");
        assert_eq!(
            insn("  notrack jmp *%rax", Arch::X86),
            ("jmp".into(), "*%rax".into())
        );
        assert_eq!(
            insn("  ldr r0, [r1, #4] @ load", Arch::Arm32).1,
            "r0, [r1, #4]"
        );
        assert_eq!(
            insn("  b.ne 1b // again", Arch::Arm64),
            ("b.ne".into(), "1b".into())
        );
        assert!(parse("msg db \"hi;\", 0", Arch::X86).insn.is_none());
        assert!(parse("section .data", Arch::X86).section == Some(Section::Data));
        assert_eq!(
            parse("main proc", Arch::X86).func_start.as_deref(),
            Some("main")
        );
        assert_eq!(
            parse("\t.type\tmain, @function", Arch::X86).declared_functions,
            vec!["main"]
        );
        assert_eq!(parse("global _start", Arch::X86).globals, vec!["_start"]);
    }

    #[test]
    fn objdump_lines() {
        let mut p = Parser::default();
        let h = p.parse("0000000000001139 <main>:", Arch::X86);
        assert_eq!(h.func_start.as_deref(), Some("main"));
        let l = p.parse(
            "    113d:\t74 05                \tje     1144 <main+0xb>",
            Arch::X86,
        );
        assert_eq!(l.address, Some(0x113d));
        assert_eq!(
            l.insn.unwrap(),
            Insn {
                mnemonic: "je".into(),
                operands: "1144 <main+0xb>".into()
            }
        );
        let l = p.parse("    1141:\tadd    $0x1,%eax", Arch::X86);
        assert_eq!(l.insn.unwrap().mnemonic, "add");
        // LLVM objdump
        let l = p.parse(
            "    113d: 74 05                        \tje\t0x1144 <main+0xb>",
            Arch::X86,
        );
        assert_eq!(l.insn.unwrap().operands, "0x1144 <main+0xb>");
        // bytes continuation line
        assert!(p.parse("    1150:\t00 00 00 ", Arch::X86).insn.is_none());
        // ARM
        let l = p.parse("   10074:\teb000002 \tbl\t10084 <foo>", Arch::Arm32);
        assert_eq!(l.insn.unwrap().mnemonic, "bl");
        let l = p.parse("   8:\t54000041 \tb.ne\t10 <f+0x10>  // b.any", Arch::Arm64);
        assert_eq!(l.insn.unwrap().operands, "10 <f+0x10>");
        let l = p.parse("   10080:\t00010094 \t.word\t0x00010094", Arch::Arm32);
        assert!(l.insn.is_none());
        let l = p.parse("    1139:\tadd    $0x1,%eax", Arch::X86);
        assert_eq!(l.insn.unwrap().mnemonic, "add");
    }

    #[test]
    fn gdb_and_ida_lines() {
        let mut p = Parser::default();
        let l = p.parse("Dump of assembler code for function main:", Arch::X86);
        assert_eq!(l.func_start.as_deref(), Some("main"));
        let l = p.parse(
            "=> 0x0000000000401136 <+16>:\tjmp    0x401140 <main+32>",
            Arch::X86,
        );
        assert_eq!(l.address, Some(0x401136));
        assert_eq!(l.insn.unwrap().operands, "0x401140 <main+32>");
        let l = p.parse("   0x0000000000401126 <+0>:\t55\tpush   %rbp", Arch::X86);
        assert_eq!(l.insn.unwrap().mnemonic, "push");

        let l = p.parse(
            ".text:0000000000401010 loc_401010:                     ; CODE XREF",
            Arch::X86,
        );
        assert_eq!(l.labels, vec!["loc_401010"]);
        let l = p.parse(
            ".text:0000000000401012                 jz      short loc_401010",
            Arch::X86,
        );
        assert_eq!(l.insn.unwrap().operands, "short loc_401010");
        let l = p.parse(
            ".text:0000000000401000 sub_401000      proc near",
            Arch::X86,
        );
        assert_eq!(l.func_start.as_deref(), Some("sub_401000"));
    }
}
