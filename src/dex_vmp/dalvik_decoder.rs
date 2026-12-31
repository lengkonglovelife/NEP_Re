//! Dalvik 16-bit Bytecode Disassembler for Extracted `zlsioh.dat` `Section[0]` `DexCode` Records.
//! Decodes real Dalvik instructions (`const/*`, `move*`, `return*`, `iget/iput/sget/sput`,
//! `invoke-virtual/direct/static/interface`, `if-*`, `goto*`, `new-instance`, `check-cast`,
//! and 2-address/3-address arithmetic) into structured `DalvikInst` items for `NEP-IR` lifting.

#[derive(Debug, Clone)]
pub enum DalvikOpKind {
    Nop,
    Move { dst: u8, src: u8, is_wide: bool },
    MoveResult { dst: u8, is_wide: bool },
    ReturnVoid,
    Return { src: u8, is_wide: bool },
    Const { dst: u8, imm: i64, is_wide: bool },
    ConstString { dst: u8, string_idx: u32 },
    CheckCast { reg: u8, type_idx: u16 },
    NewInstance { dst: u8, type_idx: u16 },
    InstanceGet { dst: u8, obj: u8, field_idx: u16 },
    InstancePut { src: u8, obj: u8, field_idx: u16 },
    StaticGet { dst: u8, field_idx: u16 },
    StaticPut { src: u8, field_idx: u16 },
    Invoke { kind: &'static str, method_idx: u16, args: Vec<u8> },
    Goto { target_pc: usize },
    IfCmp { cond: &'static str, ra: u8, rb: u8, target_pc: usize },
    IfZero { cond: &'static str, ra: u8, target_pc: usize },
    BinOp { op: &'static str, dst: u8, lhs: u8, rhs: u8 },
    BinOpLit { op: &'static str, dst: u8, lhs: u8, imm: i32 },
    Other,
}

#[derive(Debug, Clone)]
pub struct DalvikInst {
    pub pc_u16: usize,
    pub text: String,
    pub kind: DalvikOpKind,
}

fn dalvik_insn_u16_len(op: u8, w0: u16, rest: &[u16]) -> usize {
    if op == 0x00 {
        let hi = (w0 >> 8) as u8;
        match hi {
            1 => {
                // packed-switch-payload
                let sz = rest.first().copied().unwrap_or(0) as usize;
                return sz * 2 + 4;
            }
            2 => {
                // sparse-switch-payload
                let sz = rest.first().copied().unwrap_or(0) as usize;
                return sz * 4 + 2;
            }
            3 => {
                // fill-array-data-payload
                let elem_w = rest.first().copied().unwrap_or(0) as usize;
                let cnt = if rest.len() >= 3 {
                    (rest[1] as usize) | ((rest[2] as usize) << 16)
                } else {
                    0
                };
                return (cnt * elem_w + 1) / 2 + 4;
            }
            _ => return 1,
        }
    }
    match op {
        0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d..=0x1e | 0x21 | 0x27..=0x28 | 0x7b..=0x8f | 0xb0..=0xcf => 1,
        0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x1a | 0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x29
        | 0x2d..=0x3d | 0x44..=0x6d | 0x90..=0xaf | 0xd0..=0xe2 => 2,
        0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1b | 0x24..=0x26 | 0x2a..=0x2c | 0x6e..=0x72 | 0x74..=0x78 => 3,
        0x18 => 5, // const-wide (51l)
        _ => 1,
    }
}

pub fn decode_dalvik_stream(insns: &[u16]) -> Vec<DalvikInst> {
    let mut out = Vec::new();
    let mut pc = 0usize;

    while pc < insns.len() {
        let w0 = insns[pc];
        let op = (w0 & 0xFF) as u8;
        let step = dalvik_insn_u16_len(op, w0, &insns[pc + 1..]).max(1);
        if pc + step > insns.len() {
            break;
        }
        let w1 = insns.get(pc + 1).copied().unwrap_or(0);
        let w2 = insns.get(pc + 2).copied().unwrap_or(0);

        let a4 = ((w0 >> 8) & 0xF) as u8;
        let b4 = ((w0 >> 12) & 0xF) as u8;
        let aa = ((w0 >> 8) & 0xFF) as u8;

        let (kind, text) = match op {
            0x00 => (DalvikOpKind::Nop, "nop".into()),
            0x01 | 0x04 | 0x07 => (
                DalvikOpKind::Move { dst: a4, src: b4, is_wide: op == 0x04 },
                format!("move v{}, v{}", a4, b4),
            ),
            0x02 | 0x05 | 0x08 => (
                DalvikOpKind::Move { dst: aa, src: (w1 & 0xFF) as u8, is_wide: op == 0x05 },
                format!("move/from16 v{}, v{}", aa, w1),
            ),
            0x0a..=0x0d => (
                DalvikOpKind::MoveResult { dst: aa, is_wide: op == 0x0b },
                format!("move-result v{}", aa),
            ),
            0x0e => (DalvikOpKind::ReturnVoid, "return-void".into()),
            0x0f..=0x11 => (
                DalvikOpKind::Return { src: aa, is_wide: op == 0x10 },
                format!("return v{}", aa),
            ),
            0x12 => {
                let imm = ((b4 as i8) << 4 >> 4) as i64;
                (
                    DalvikOpKind::Const { dst: a4, imm, is_wide: false },
                    format!("const/4 v{}, #{}", a4, imm),
                )
            }
            0x13 => {
                let imm = (w1 as i16) as i64;
                (
                    DalvikOpKind::Const { dst: aa, imm, is_wide: false },
                    format!("const/16 v{}, #{}", aa, imm),
                )
            }
            0x14 => {
                let imm = ((w1 as u32) | ((w2 as u32) << 16)) as i32 as i64;
                (
                    DalvikOpKind::Const { dst: aa, imm, is_wide: false },
                    format!("const v{}, #0x{:x}", aa, imm),
                )
            }
            0x15 => {
                let imm = ((w1 as u32) << 16) as i32 as i64;
                (
                    DalvikOpKind::Const { dst: aa, imm, is_wide: false },
                    format!("const/high16 v{}, #0x{:x}", aa, imm),
                )
            }
            0x16 => {
                let imm = (w1 as i16) as i64;
                (
                    DalvikOpKind::Const { dst: aa, imm, is_wide: true },
                    format!("const-wide/16 v{}, #{}", aa, imm),
                )
            }
            0x1a => (
                DalvikOpKind::ConstString { dst: aa, string_idx: w1 as u32 },
                format!("const-string v{}, string@0x{:04x}", aa, w1),
            ),
            0x1b => {
                let sidx = (w1 as u32) | ((w2 as u32) << 16);
                (
                    DalvikOpKind::ConstString { dst: aa, string_idx: sidx },
                    format!("const-string/jumbo v{}, string@0x{:08x}", aa, sidx),
                )
            }
            0x1f => (
                DalvikOpKind::CheckCast { reg: aa, type_idx: w1 },
                format!("check-cast v{}, type@0x{:04x}", aa, w1),
            ),
            0x22 => (
                DalvikOpKind::NewInstance { dst: aa, type_idx: w1 },
                format!("new-instance v{}, type@0x{:04x}", aa, w1),
            ),
            0x28 => {
                let rel = (aa as i8) as isize;
                let tgt = ((pc as isize) + rel).max(0) as usize;
                (DalvikOpKind::Goto { target_pc: tgt }, format!("goto 0x{:04x}", tgt))
            }
            0x29 => {
                let rel = (w1 as i16) as isize;
                let tgt = ((pc as isize) + rel).max(0) as usize;
                (DalvikOpKind::Goto { target_pc: tgt }, format!("goto/16 0x{:04x}", tgt))
            }
            0x32..=0x37 => {
                let cond = match op {
                    0x32 => "eq",
                    0x33 => "ne",
                    0x34 => "lt",
                    0x35 => "ge",
                    0x36 => "gt",
                    _ => "le",
                };
                let tgt = ((pc as isize) + ((w1 as i16) as isize)).max(0) as usize;
                (
                    DalvikOpKind::IfCmp { cond, ra: a4, rb: b4, target_pc: tgt },
                    format!("if-{} v{}, v{}, 0x{:04x}", cond, a4, b4, tgt),
                )
            }
            0x38..=0x3d => {
                let cond = match op {
                    0x38 => "eqz",
                    0x39 => "nez",
                    0x3a => "ltz",
                    0x3b => "gez",
                    0x3c => "gtz",
                    _ => "lez",
                };
                let tgt = ((pc as isize) + ((w1 as i16) as isize)).max(0) as usize;
                (
                    DalvikOpKind::IfZero { cond, ra: aa, target_pc: tgt },
                    format!("if-{} v{}, 0x{:04x}", cond, aa, tgt),
                )
            }
            0x52..=0x58 => (
                DalvikOpKind::InstanceGet { dst: a4, obj: b4, field_idx: w1 },
                format!("iget v{}, v{}, field@0x{:04x}", a4, b4, w1),
            ),
            0x59..=0x5f => (
                DalvikOpKind::InstancePut { src: a4, obj: b4, field_idx: w1 },
                format!("iput v{}, v{}, field@0x{:04x}", a4, b4, w1),
            ),
            0x60..=0x66 => (
                DalvikOpKind::StaticGet { dst: aa, field_idx: w1 },
                format!("sget v{}, field@0x{:04x}", aa, w1),
            ),
            0x67..=0x6d => (
                DalvikOpKind::StaticPut { src: aa, field_idx: w1 },
                format!("sput v{}, field@0x{:04x}", aa, w1),
            ),
            0x6e..=0x72 => {
                let ikind = match op {
                    0x6e => "invoke-virtual",
                    0x6f => "invoke-super",
                    0x70 => "invoke-direct",
                    0x71 => "invoke-static",
                    _ => "invoke-interface",
                };
                let argc = (b4 as usize).min(5);
                let raw_regs = [
                    (w2 & 0xF) as u8,
                    ((w2 >> 4) & 0xF) as u8,
                    ((w2 >> 8) & 0xF) as u8,
                    ((w2 >> 12) & 0xF) as u8,
                    a4,
                ];
                let args = raw_regs[..argc].to_vec();
                let arg_txt: Vec<String> = args.iter().map(|r| format!("v{}", r)).collect();
                (
                    DalvikOpKind::Invoke { kind: ikind, method_idx: w1, args },
                    format!("{} {{{}}}, method@0x{:04x}", ikind, arg_txt.join(", "), w1),
                )
            }
            0x74..=0x78 => {
                let ikind = match op {
                    0x74 => "invoke-virtual/range",
                    0x75 => "invoke-super/range",
                    0x76 => "invoke-direct/range",
                    0x77 => "invoke-static/range",
                    _ => "invoke-interface/range",
                };
                let cnt = (aa as usize).min(8);
                let mut args = Vec::with_capacity(cnt);
                for k in 0..cnt {
                    args.push((w2.wrapping_add(k as u16) & 0xFF) as u8);
                }
                (
                    DalvikOpKind::Invoke { kind: ikind, method_idx: w1, args },
                    format!("{} {{v{}..+{}}}, method@0x{:04x}", ikind, w2, aa, w1),
                )
            }
            0x90..=0x9a => {
                let bop = match op {
                    0x90 => "add",
                    0x91 => "sub",
                    0x92 => "mul",
                    0x93 => "div",
                    0x94 => "rem",
                    0x95 => "and",
                    0x96 => "or",
                    0x97 => "xor",
                    0x98 => "shl",
                    0x99 => "shr",
                    _ => "ushr",
                };
                let rb = (w1 & 0xFF) as u8;
                let rc = ((w1 >> 8) & 0xFF) as u8;
                (
                    DalvikOpKind::BinOp { op: bop, dst: aa, lhs: rb, rhs: rc },
                    format!("{}-int v{}, v{}, v{}", bop, aa, rb, rc),
                )
            }
            0xb0..=0xba => {
                let bop = match op {
                    0xb0 => "add",
                    0xb1 => "sub",
                    0xb2 => "mul",
                    0xb3 => "div",
                    0xb4 => "rem",
                    0xb5 => "and",
                    0xb6 => "or",
                    0xb7 => "xor",
                    0xb8 => "shl",
                    0xb9 => "shr",
                    _ => "ushr",
                };
                (
                    DalvikOpKind::BinOp { op: bop, dst: a4, lhs: a4, rhs: b4 },
                    format!("{}-int/2addr v{}, v{}", bop, a4, b4),
                )
            }
            0xd0..=0xe2 => {
                let is_lit8 = op >= 0xd8;
                let bop = match if is_lit8 { op - 0xd8 } else { op - 0xd0 } {
                    0 => "add",
                    1 => "rsub",
                    2 => "mul",
                    3 => "div",
                    4 => "rem",
                    5 => "and",
                    6 => "or",
                    7 => "xor",
                    8 => "shl",
                    9 => "shr",
                    _ => "ushr",
                };
                let (dst, lhs, imm) = if is_lit8 {
                    (aa, (w1 & 0xFF) as u8, ((w1 >> 8) as u8 as i8) as i32)
                } else {
                    (a4, b4, (w1 as i16) as i32)
                };
                (
                    DalvikOpKind::BinOpLit { op: bop, dst, lhs, imm },
                    format!("{}-int/lit v{}, v{}, #{}", bop, dst, lhs, imm),
                )
            }
            _ => (
                DalvikOpKind::Other,
                format!("dalvik_op_0x{:02x} (len={})", op, step),
            ),
        };

        out.push(DalvikInst {
            pc_u16: pc,
            text,
            kind,
        });
        pc += step;
    }
    out
}
