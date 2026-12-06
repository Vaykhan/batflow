//! Architecture detection and control-flow classification of instructions.

/// The instruction-set families the flow view understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arch {
    /// x86 and x86-64, in Intel or AT&T syntax.
    X86,
    /// 32-bit ARM (A32 and Thumb).
    Arm32,
    /// AArch64.
    Arm64,
}

impl Arch {
    /// The name of the bundled syntax that highlights this architecture best.
    pub(crate) fn syntax_name(self) -> &'static str {
        match self {
            Arch::X86 => "x86_64 Assembly",
            Arch::Arm32 | Arch::Arm64 => "ARM Assembly",
        }
    }
}

/// How an instruction affects control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowKind {
    /// Execution continues with the next instruction.
    Normal,
    /// A jump. Its target is the last operand (a label, an address or a register).
    Jump,
    /// A call: execution resumes after it, unless the callee never returns.
    Call,
    /// Leaves the function.
    Return,
    /// Stops execution (`ud2`, `hlt`, `udf`, `brk`).
    Stop,
}

/// The control-flow class of one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Class {
    pub kind: FlowKind,
    /// Whether the transfer only happens when a condition holds.
    pub conditional: bool,
    /// The target is computed at run time even if the operand looks like a name
    /// (`tbb`, `tbh`, `add pc, ...`).
    pub forced_indirect: bool,
}

impl Class {
    const NORMAL: Class = Class::new(FlowKind::Normal, false);

    const fn new(kind: FlowKind, conditional: bool) -> Class {
        Class {
            kind,
            conditional,
            forced_indirect: false,
        }
    }

    const fn indirect(kind: FlowKind, conditional: bool) -> Class {
        Class {
            kind,
            conditional,
            forced_indirect: true,
        }
    }

    pub(crate) fn ends_block(&self) -> bool {
        matches!(
            self.kind,
            FlowKind::Jump | FlowKind::Return | FlowKind::Stop
        )
    }
}

/// Guesses the architecture from the text of a listing.
pub(crate) fn detect(lines: &[String]) -> Arch {
    let mut x86 = 0usize;
    let mut arm32 = 0usize;
    let mut arm64 = 0usize;

    for line in lines {
        let lower = line.to_ascii_lowercase();

        // objdump's "file format" banner and assembler directives are decisive.
        if lower.contains("file format") {
            if lower.contains("aarch64") || lower.contains("arm64") {
                return Arch::Arm64;
            }
            if lower.contains("arm") {
                return Arch::Arm32;
            }
            if lower.contains("x86") || lower.contains("i386") || lower.contains("amd64") {
                return Arch::X86;
            }
        }
        let trimmed = lower.trim_start();
        if trimmed.starts_with(".intel_syntax")
            || trimmed.starts_with(".att_syntax")
            || trimmed.starts_with(".code64")
            || trimmed.starts_with(".code32")
            || trimmed.starts_with("bits ")
            || trimmed.starts_with("[bits ")
        {
            x86 += 50;
        }
        if trimmed.starts_with(".syntax unified")
            || trimmed.starts_with(".thumb")
            || trimmed.starts_with(".arm")
            || trimmed.starts_with(".fpu")
        {
            arm32 += 50;
        }
        if trimmed.starts_with(".arch armv8")
            || trimmed.starts_with(".arch armv9")
            || trimmed.starts_with(".arch_extension")
        {
            arm64 += 50;
        }

        for word in words(&lower) {
            let w = word.trim_start_matches('%');
            if word.starts_with('%') && is_x86_register(w) {
                x86 += 2;
            } else if is_x86_scoring_register(w) {
                x86 += 1;
            } else if is_arm64_register(w) || w.starts_with("b.") && is_arm_cond(&w[2..]) {
                arm64 += 1;
            } else if is_arm32_only_register(w) {
                arm32 += 1;
            }
        }
        if lower.contains('{')
            && (lower.contains("push")
                || lower.contains("pop")
                || lower.contains("ldm")
                || lower.contains("stm"))
        {
            arm32 += 2;
        }
    }

    if arm64 > x86 && arm64 >= arm32 {
        Arch::Arm64
    } else if arm32 > x86 && arm32 > arm64 {
        Arch::Arm32
    } else {
        Arch::X86
    }
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '%' || c == '.' || c == '_'))
        .filter(|w| !w.is_empty())
}

/// x86 registers whose names cannot be mistaken for ARM words (`bl`, `sp`, `al` can).
fn is_x86_scoring_register(w: &str) -> bool {
    is_x86_named_register(w) && w.len() >= 3
}

fn is_x86_named_register(w: &str) -> bool {
    matches!(
        w,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rsp"
            | "rbp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "esp"
            | "ebp"
            | "eip"
            | "al"
            | "ah"
            | "bl"
            | "bh"
            | "cl"
            | "ch"
            | "dl"
            | "dh"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "sil"
            | "dil"
            | "spl"
            | "bpl"
    ) || (w.starts_with("xmm") || w.starts_with("ymm") || w.starts_with("zmm"))
        && w[3..].chars().all(|c| c.is_ascii_digit())
        && w.len() > 3
}

/// Every x86 general purpose register, AT&T `%` prefix already removed.
pub(crate) fn is_x86_register(w: &str) -> bool {
    let w = w.trim_start_matches('%');
    if is_x86_named_register(w) {
        return true;
    }
    if matches!(w, "sp" | "bp" | "cs" | "ds" | "es" | "fs" | "gs" | "ss") {
        return true;
    }
    // r8 .. r15 with optional d/w/b suffix
    if let Some(rest) = w.strip_prefix('r') {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let suffix = &rest[digits.len()..];
        if let Ok(n) = digits.parse::<u32>() {
            return (8..=15).contains(&n) && matches!(suffix, "" | "d" | "w" | "b" | "l");
        }
    }
    false
}

fn is_arm64_register(w: &str) -> bool {
    if matches!(w, "xzr" | "wzr" | "x29" | "x30") {
        return true;
    }
    let mut chars = w.chars();
    match chars.next() {
        Some('x') | Some('w') => {
            let rest = chars.as_str();
            !rest.is_empty()
                && rest.len() <= 2
                && rest.chars().all(|c| c.is_ascii_digit())
                && rest.parse::<u32>().is_ok_and(|n| n <= 30)
        }
        _ => false,
    }
}

fn is_arm32_only_register(w: &str) -> bool {
    if matches!(w, "lr" | "pc" | "fp" | "ip" | "sb" | "sl") {
        return true;
    }
    w.strip_prefix('r')
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| n <= 7)
        && w.len() == 2
}

/// Registers that make an operand an indirect branch target.
pub(crate) fn is_register(arch: Arch, w: &str) -> bool {
    let w = w.trim().to_ascii_lowercase();
    match arch {
        Arch::X86 => is_x86_register(&w),
        Arch::Arm32 | Arch::Arm64 => {
            is_arm64_register(&w)
                || is_arm32_only_register(&w)
                || matches!(w.as_str(), "sp")
                || w.strip_prefix('r')
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n <= 15)
        }
    }
}

pub(crate) fn is_arm_cond(s: &str) -> bool {
    matches!(
        s,
        "eq" | "ne"
            | "cs"
            | "hs"
            | "cc"
            | "lo"
            | "mi"
            | "pl"
            | "vs"
            | "vc"
            | "hi"
            | "ls"
            | "ge"
            | "lt"
            | "gt"
            | "le"
            | "al"
    )
}

/// Classifies a lowercased mnemonic (prefixes removed) with its operands.
pub(crate) fn classify(arch: Arch, mnemonic: &str, operands: &str) -> Class {
    match arch {
        Arch::X86 => classify_x86(mnemonic),
        Arch::Arm32 | Arch::Arm64 => classify_arm(mnemonic, operands),
    }
}

fn classify_x86(m: &str) -> Class {
    // Branch hints: `jne,pt`
    let m = m.split(',').next().unwrap_or(m);
    match m {
        "jmp" | "jmpq" | "jmpl" | "jmpw" | "ljmp" | "ljmpl" | "ljmpq" | "ljmpw" => {
            Class::new(FlowKind::Jump, false)
        }
        "call" | "callq" | "calll" | "callw" | "lcall" | "lcallq" | "lcalll" => {
            Class::new(FlowKind::Call, false)
        }
        "ret" | "retq" | "retl" | "retw" | "retn" | "retf" | "retfq" | "lret" | "lretq"
        | "lretl" | "iret" | "iretd" | "iretq" | "iretw" | "sysret" | "sysretq" | "sysretl"
        | "sysexit" | "sysexitq" | "sysexitl" | "uiret" | "eretu" | "erets" => {
            Class::new(FlowKind::Return, false)
        }
        "ud2" | "ud1" | "ud0" | "ud2a" | "ud2b" | "hlt" => Class::new(FlowKind::Stop, false),
        "loop" | "loope" | "loopne" | "loopz" | "loopnz" | "loopl" | "loopq" | "loopel"
        | "loopnel" | "xbegin" => Class::new(FlowKind::Jump, true),
        _ if is_x86_jcc(m) => Class::new(FlowKind::Jump, true),
        _ => Class::NORMAL,
    }
}

fn is_x86_jcc(m: &str) -> bool {
    matches!(
        m,
        "ja" | "jae"
            | "jb"
            | "jbe"
            | "jc"
            | "je"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "jna"
            | "jnae"
            | "jnb"
            | "jnbe"
            | "jnc"
            | "jne"
            | "jng"
            | "jnge"
            | "jnl"
            | "jnle"
            | "jno"
            | "jnp"
            | "jns"
            | "jnz"
            | "jo"
            | "jp"
            | "jpe"
            | "jpo"
            | "js"
            | "jz"
            | "jcxz"
            | "jecxz"
            | "jrcxz"
    )
}

/// Splits an ARM condition code off the end of `m` if `m` is `base` + condition.
fn arm_base_cond<'a>(m: &'a str, base: &str) -> Option<Option<&'a str>> {
    let rest = m.strip_prefix(base)?;
    if rest.is_empty() {
        Some(None)
    } else if is_arm_cond(rest) {
        Some(Some(rest))
    } else {
        None
    }
}

fn arm_conditional(cond: Option<&str>) -> bool {
    cond.is_some_and(|c| c != "al")
}

fn classify_arm(m: &str, operands: &str) -> Class {
    // Width qualifiers: `b.w`, `bne.n`, `ldr.w`
    let m = m
        .strip_suffix(".w")
        .or_else(|| m.strip_suffix(".n"))
        .unwrap_or(m);

    // AArch64 conditional branches: b.ne, bc.eq
    if let Some(cond) = m.strip_prefix("b.").or_else(|| m.strip_prefix("bc.")) {
        if is_arm_cond(cond) {
            return Class::new(FlowKind::Jump, cond != "al");
        }
    }

    match m {
        "b" | "bal" => return Class::new(FlowKind::Jump, false),
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" => {
            return Class::new(FlowKind::Return, false)
        }
        "br" | "braa" | "brab" | "braaz" | "brabz" => return Class::new(FlowKind::Jump, false),
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => {
            return Class::new(FlowKind::Call, false)
        }
        "cbz" | "cbnz" | "tbz" | "tbnz" => return Class::new(FlowKind::Jump, true),
        "tbb" | "tbh" => return Class::indirect(FlowKind::Jump, false),
        "udf" | "brk" | "hlt" => return Class::new(FlowKind::Stop, false),
        _ => {}
    }

    // A32/T32 conditional branches: beq, blt, bls ... (checked before `bl`,
    // because `blt`, `ble` and `bls` are branches, not calls).
    if let Some(cond) = m.strip_prefix('b') {
        if is_arm_cond(cond) {
            return Class::new(FlowKind::Jump, cond != "al");
        }
    }
    if let Some(cond) = arm_base_cond(m, "bx") {
        let target = operands.trim().to_ascii_lowercase();
        let kind = if target == "lr" {
            FlowKind::Return
        } else {
            FlowKind::Jump
        };
        return Class::new(kind, arm_conditional(cond));
    }
    if arm_base_cond(m, "blx").is_some() || arm_base_cond(m, "bl").is_some() {
        // A conditional call still falls through, so it is just a call.
        return Class::new(FlowKind::Call, false);
    }

    // Instructions that write the program counter.
    let ops = operands.to_ascii_lowercase();
    for base in [
        "pop", "ldmia", "ldmfd", "ldm", "ldmib", "ldmda", "ldmdb", "ldmea", "ldmed",
    ] {
        if let Some(cond) = arm_base_cond(m, base) {
            if register_list_has_pc(&ops) {
                return Class::new(FlowKind::Return, arm_conditional(cond));
            }
            return Class::NORMAL;
        }
    }
    let first_operand = ops.split(',').next().unwrap_or("").trim();
    if first_operand == "pc" {
        for base in [
            "ldr", "mov", "add", "sub", "orr", "and", "eor", "bic", "lsl", "lsr",
        ] {
            if let Some(cond) = arm_base_cond(m, base) {
                let returns = (base == "ldr" && ops.contains("[sp]"))
                    || (base == "mov" && ops.split(',').nth(1).map(str::trim) == Some("lr"));
                return if returns {
                    Class::new(FlowKind::Return, arm_conditional(cond))
                } else {
                    Class::indirect(FlowKind::Jump, arm_conditional(cond))
                };
            }
        }
    }

    Class::NORMAL
}

fn register_list_has_pc(ops: &str) -> bool {
    let Some(start) = ops.find('{') else {
        return false;
    };
    let end = ops[start..].find('}').map_or(ops.len(), |e| start + e);
    ops[start + 1..end]
        .split(',')
        .any(|r| r.trim() == "pc" || r.trim() == "r15")
}

/// Functions that never return: a call to one of them ends a block.
pub(crate) fn is_noreturn(name: &str) -> bool {
    let name = name
        .trim_start_matches('_')
        .split(['@', '+'])
        .next()
        .unwrap_or(name);
    matches!(
        name,
        "exit"
            | "Exit"
            | "abort"
            | "stack_chk_fail"
            | "assert_fail"
            | "assert_rtn"
            | "cxa_throw"
            | "cxa_rethrow"
            | "Unwind_Resume"
            | "fortify_fail"
            | "chk_fail"
            | "err"
            | "errx"
            | "verr"
            | "verrx"
            | "longjmp"
            | "siglongjmp"
            | "pthread_exit"
            | "quick_exit"
            | "libc_start_main"
            | "ExitProcess"
            | "ExitThread"
            | "panic"
    ) || name.contains("panic_fmt")
        || name.contains("panicking")
        || name.starts_with("ZN4core9panicking")
}

/// Whether `m` looks like a real mnemonic of `arch`. Used to tell assembly
/// apart from ordinary text that happens to start with a word.
pub(crate) fn is_known_mnemonic(arch: Arch, m: &str) -> bool {
    if classify(arch, m, "").kind != FlowKind::Normal {
        return true;
    }
    match arch {
        Arch::X86 => known_x86(m),
        Arch::Arm32 | Arch::Arm64 => known_arm(m),
    }
}

fn known_x86(m: &str) -> bool {
    const EXACT: &[&str] = &[
        "add",
        "adc",
        "sub",
        "sbb",
        "imul",
        "mul",
        "idiv",
        "div",
        "inc",
        "dec",
        "neg",
        "not",
        "and",
        "or",
        "xor",
        "test",
        "cmp",
        "shl",
        "shr",
        "sal",
        "sar",
        "rol",
        "ror",
        "rcl",
        "rcr",
        "shld",
        "shrd",
        "lea",
        "push",
        "pop",
        "pusha",
        "popa",
        "pushf",
        "popf",
        "pushfq",
        "popfq",
        "nop",
        "leave",
        "enter",
        "cdq",
        "cqo",
        "cwd",
        "cbw",
        "cwde",
        "cdqe",
        "cltq",
        "cqto",
        "cltd",
        "cwtl",
        "syscall",
        "sysenter",
        "int",
        "int3",
        "into",
        "endbr64",
        "endbr32",
        "xchg",
        "cmpxchg",
        "xadd",
        "bswap",
        "bt",
        "bts",
        "btr",
        "btc",
        "bsf",
        "bsr",
        "lzcnt",
        "tzcnt",
        "popcnt",
        "cpuid",
        "rdtsc",
        "rdtscp",
        "pause",
        "lfence",
        "sfence",
        "mfence",
        "clc",
        "stc",
        "cmc",
        "cld",
        "std",
        "cli",
        "sti",
        "lahf",
        "sahf",
        "stos",
        "stosb",
        "stosw",
        "stosd",
        "stosq",
        "lods",
        "lodsb",
        "lodsd",
        "lodsq",
        "scas",
        "scasb",
        "cmps",
        "cmpsb",
        "in",
        "out",
        "wait",
        "xlat",
        "aaa",
        "das",
        "daa",
        "aas",
        "andn",
        "bextr",
        "blsi",
        "blsr",
        "pdep",
        "pext",
        "rorx",
        "sarx",
        "shlx",
        "shrx",
        "crc32",
        "prefetchnta",
        "prefetcht0",
        "prefetcht1",
        "prefetchw",
        "clflush",
        "wrmsr",
        "rdmsr",
        "invlpg",
        "lgdt",
        "lidt",
        "ltr",
        "swapgs",
        "xgetbv",
        "xsave",
        "xrstor",
        "emms",
        "vzeroupper",
        "vzeroall",
        "ldmxcsr",
        "stmxcsr",
        "nopw",
        "nopl",
        "data16",
    ];
    const PREFIXES: &[&str] = &[
        "mov",
        "cmov",
        "set",
        "lea",
        "add",
        "sub",
        "cmp",
        "xor",
        "and",
        "or",
        "test",
        "push",
        "pop",
        "inc",
        "dec",
        "imul",
        "mul",
        "idiv",
        "div",
        "neg",
        "not",
        "shl",
        "shr",
        "sar",
        "sal",
        "rol",
        "ror",
        "cvt",
        "pxor",
        "pand",
        "por",
        "padd",
        "psub",
        "pmul",
        "pcmp",
        "pshuf",
        "punpck",
        "pack",
        "pmov",
        "pmin",
        "pmax",
        "psll",
        "psrl",
        "psra",
        "palign",
        "pinsr",
        "pextr",
        "pbroadcast",
        "ptest",
        "pmadd",
        "pavg",
        "psadbw",
        "pclmul",
        "aes",
        "sha",
        "xorp",
        "andp",
        "orp",
        "andnp",
        "addp",
        "adds",
        "subp",
        "subs",
        "mulp",
        "muls",
        "divp",
        "divs",
        "sqrt",
        "maxp",
        "maxs",
        "minp",
        "mins",
        "ucomis",
        "comis",
        "unpck",
        "shufp",
        "blend",
        "round",
        "rcp",
        "rsqrt",
        "hadd",
        "hsub",
        "dpp",
        "insertps",
        "extractps",
        "lddqu",
        "movnt",
        "v",
        "f",
        "rep",
        "stos",
        "lods",
        "scas",
        "cmps",
        "movs",
        "xchg",
        "nop",
        "bt",
        "kmov",
        "kand",
        "kor",
        "kxor",
        "knot",
        "kshift",
    ];
    let m = m.split(',').next().unwrap_or(m);
    EXACT.contains(&m)
        || PREFIXES.iter().any(|p| {
            m.starts_with(p)
                && m.len() <= p.len() + 8
                && m.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

fn known_arm(m: &str) -> bool {
    const BASES: &[&str] = &[
        "mov", "mvn", "movz", "movn", "movk", "movw", "movt", "add", "adc", "sub", "sbc", "rsb",
        "rsc", "mul", "mla", "mls", "umull", "smull", "umlal", "smlal", "madd", "msub", "smaddl",
        "umaddl", "smulh", "umulh", "sdiv", "udiv", "and", "orr", "eor", "bic", "orn", "eon",
        "lsl", "lsr", "asr", "ror", "rrx", "cmp", "cmn", "tst", "teq", "ldr", "ldrb", "ldrh",
        "ldrsb", "ldrsh", "ldrsw", "ldrd", "ldrex", "ldxr", "ldaxr", "ldar", "ldur", "ldurb",
        "ldurh", "ldursw", "str", "strb", "strh", "strd", "strex", "stxr", "stlxr", "stlr", "stur",
        "sturb", "sturh", "ldp", "stp", "ldnp", "stnp", "ldpsw", "ldm", "ldmia", "ldmfd", "ldmdb",
        "stm", "stmia", "stmdb", "stmfd", "push", "pop", "adr", "adrp", "nop", "svc", "swi",
        "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "ccmp", "ccmn",
        "sxtw", "sxth", "sxtb", "uxtw", "uxth", "uxtb", "ubfx", "sbfx", "ubfiz", "sbfiz", "bfi",
        "bfxil", "bfc", "clz", "cls", "rbit", "rev", "rev16", "rev32", "extr", "fmov", "fadd",
        "fsub", "fmul", "fdiv", "fcmp", "fcmpe", "fcvt", "fcvtzs", "fcvtzu", "scvtf", "ucvtf",
        "fsqrt", "fabs", "fneg", "fmadd", "fmsub", "fcsel", "fmax", "fmin", "vmov", "vadd", "vsub",
        "vmul", "vldr", "vstr", "vpush", "vpop", "vcmp", "vmrs", "vcvt", "it", "ite", "itt",
        "itet", "itte", "ittt", "itee", "dmb", "dsb", "isb", "mrs", "msr", "cps", "cpsid", "cpsie",
        "wfi", "wfe", "sev", "yield", "paciasp", "autiasp", "pacibsp", "autibsp", "bti", "hint",
        "dup", "ins", "umov", "smov", "ld1", "st1", "ld2", "st2", "ld1r", "cnt", "addv", "uaddlv",
        "zip1", "zip2", "uzp1", "uzp2", "trn1", "trn2", "ext", "tbl", "neg", "negs", "ngc", "mneg",
        "smnegl", "sxtab", "uxtab", "uxtah", "ssat", "usat", "qadd", "qsub", "prfm", "prfum",
        "clrex", "casal", "ldadd", "swp", "stadd",
    ];
    let base = m.split('.').next().unwrap_or(m);
    let candidates = [
        Some(base),
        base.strip_suffix('s'),
        (base.len() > 2 && is_arm_cond(&base[base.len() - 2..])).then(|| &base[..base.len() - 2]),
        (base.len() > 3
            && is_arm_cond(&base[base.len() - 2..])
            && base[..base.len() - 2].ends_with('s'))
        .then(|| &base[..base.len() - 3]),
    ];
    candidates.into_iter().flatten().any(|c| BASES.contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_classes() {
        assert_eq!(classify(Arch::X86, "jmp", "").kind, FlowKind::Jump);
        assert!(classify(Arch::X86, "jne", "").conditional);
        assert!(classify(Arch::X86, "jne,pt", "").conditional);
        assert_eq!(classify(Arch::X86, "callq", "").kind, FlowKind::Call);
        assert_eq!(classify(Arch::X86, "retq", "").kind, FlowKind::Return);
        assert_eq!(classify(Arch::X86, "ud2", "").kind, FlowKind::Stop);
        assert_eq!(classify(Arch::X86, "mov", "").kind, FlowKind::Normal);
    }

    #[test]
    fn arm_classes() {
        let c = |m: &str, o: &str| classify(Arch::Arm32, m, o);
        assert_eq!(c("b", "loop").kind, FlowKind::Jump);
        assert!(!c("b", "loop").conditional);
        assert!(c("beq", "loop").conditional);
        assert!(c("blt", "loop").conditional);
        assert!(c("bls", "loop").conditional);
        assert!(c("bne.w", "loop").conditional);
        assert_eq!(c("bl", "printf").kind, FlowKind::Call);
        assert_eq!(c("bleq", "printf").kind, FlowKind::Call);
        assert_eq!(c("blx", "r3").kind, FlowKind::Call);
        assert_eq!(c("bx", "lr").kind, FlowKind::Return);
        assert!(c("bxeq", "lr").conditional);
        assert_eq!(c("bx", "r3").kind, FlowKind::Jump);
        assert_eq!(c("pop", "{r4, pc}").kind, FlowKind::Return);
        assert_eq!(c("pop", "{r4, lr}").kind, FlowKind::Normal);
        assert_eq!(c("ldmfd", "sp!, {r4-r6, pc}").kind, FlowKind::Return);
        assert_eq!(c("mov", "pc, lr").kind, FlowKind::Return);
        assert!(c("ldr", "pc, [r3, r2, lsl #2]").forced_indirect);
        assert!(c("cbz", "r0, done").conditional);

        let a = |m: &str| classify(Arch::Arm64, m, "");
        assert!(a("b.ne").conditional);
        assert!(a("tbnz").conditional);
        assert_eq!(a("ret").kind, FlowKind::Return);
        assert_eq!(a("br").kind, FlowKind::Jump);
        assert_eq!(a("blr").kind, FlowKind::Call);
    }

    #[test]
    fn arch_detection() {
        let l = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(detect(&l(&["mov rax, rbx", "jmp .L1"])), Arch::X86);
        assert_eq!(detect(&l(&["movq %rsp, %rbp"])), Arch::X86);
        assert_eq!(
            detect(&l(&["ldr x0, [sp, #8]", "b.ne 1f", "ret"])),
            Arch::Arm64
        );
        assert_eq!(
            detect(&l(&["push {r4, lr}", "ldr r0, [r1]", "bx lr"])),
            Arch::Arm32
        );
        assert_eq!(
            detect(&l(&["a.out:     file format elf64-littleaarch64"])),
            Arch::Arm64
        );
    }
}
