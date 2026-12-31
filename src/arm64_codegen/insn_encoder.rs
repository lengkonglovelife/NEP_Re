//! Pure-Rust Native AArch64 32-bit Machine Code Encoder (`NEP-IR` v1.0 -> `Vec<u8>`).
//! Supports direct `[sp, #imm]` single-instruction addressing, IEEE-754 scalar floating-point
//! encodings (`FMOV`, `FADD`, `FSUB`, `FMUL`, `FDIV`, `FCMP`, `SCVTF`, `FCVTZS`), two-pass
//! local branch fixups, and position-aware PC-relative external relocations (`ADRP + ADD` for
//! internal `.rodata`/`.data` symbols and `BL #plt_va` for external libc PLT calls!).

use crate::arm64_codegen::reg_alloc::{allocate_registers, FunctionRegPlan, PhysLoc};
use crate::ir::types::{
    CallCallee, IrBinOp, IrCastKind, IrCmpOp, IrFunction, IrInst, IrModule, IrReg, IrVal, IrWidth,
};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum ExternalFixupKind {
    AdrpAdd { rd: u8, target_va: u64 },
    BlCall { target_va: u64 },
}

#[derive(Debug, Clone)]
pub struct ExternalFixup {
    pub insn_idx: usize,
    pub kind: ExternalFixupKind,
}

#[derive(Debug, Clone)]
pub struct EncodedArm64Func {
    pub name: String,
    pub origin_va: u64,
    pub words: Vec<u32>,
    pub external_fixups: Vec<ExternalFixup>,
}

impl EncodedArm64Func {
    /// Materializes PC-relative `ADRP + ADD` and `BL #target_va` instructions once the
    /// function's injection base address `base_va` inside the ELF binary is known!
    pub fn materialize_bytes_at_va(&self, base_va: u64) -> Vec<u8> {
        let mut w = self.words.clone();
        for fx in &self.external_fixups {
            let pc = base_va + (fx.insn_idx as u64) * 4;
            match fx.kind {
                ExternalFixupKind::AdrpAdd { rd, target_va } => {
                    if fx.insn_idx + 1 < w.len() {
                        let page_delta =
                            (((target_va & !0xFFF) as i64) - ((pc & !0xFFF) as i64)) >> 12;
                        if (-(1 << 20)..(1 << 20)).contains(&page_delta) {
                            let u = (page_delta as u32) & 0x1F_FFFF;
                            let immlo = u & 3;
                            let immhi = (u >> 2) & 0x7_FFFF;
                            w[fx.insn_idx] = 0x9000_0000
                                | (immlo << 29)
                                | (immhi << 5)
                                | ((rd as u32) & 0x1F);
                            let lo12 = (target_va & 0xFFF) as u16;
                            w[fx.insn_idx + 1] = enc_add_imm64(rd, rd, lo12, false);
                        }
                    }
                }
                ExternalFixupKind::BlCall { target_va } => {
                    if fx.insn_idx < w.len() {
                        let delta = ((target_va as i64) - (pc as i64)) / 4;
                        if (-0x0200_0000..0x0200_0000).contains(&delta) {
                            w[fx.insn_idx] = 0x9400_0000 | ((delta as u32) & 0x03FF_FFFF);
                        }
                    }
                }
            }
        }
        let mut bytes = Vec::with_capacity(w.len() * 4);
        for word in w {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

enum BranchFixupKind {
    UncondB,
    Cbnz32(u8),
}

struct BranchFixup {
    insn_idx: usize,
    target_label: String,
    kind: BranchFixupKind,
}

#[inline]
fn enc_add_imm64(rd: u8, rn: u8, imm12: u16, lsl12: bool) -> u32 {
    let sh = if lsl12 { 1u32 << 22 } else { 0 };
    0x9100_0000
        | sh
        | (((imm12 as u32) & 0xFFF) << 10)
        | (((rn as u32) & 0x1F) << 5)
        | ((rd as u32) & 0x1F)
}

#[inline]
fn enc_sub_imm64(rd: u8, rn: u8, imm12: u16, lsl12: bool) -> u32 {
    let sh = if lsl12 { 1u32 << 22 } else { 0 };
    0xD100_0000
        | sh
        | (((imm12 as u32) & 0xFFF) << 10)
        | (((rn as u32) & 0x1F) << 5)
        | ((rd as u32) & 0x1F)
}

#[inline]
fn enc_stp64_off(rt: u8, rt2: u8, rn: u8, byte_off: i32) -> u32 {
    let imm7 = (((byte_off / 8) as u32) & 0x7F) << 15;
    0xA900_0000
        | imm7
        | (((rt2 as u32) & 0x1F) << 10)
        | (((rn as u32) & 0x1F) << 5)
        | ((rt as u32) & 0x1F)
}

#[inline]
fn enc_ldp64_off(rt: u8, rt2: u8, rn: u8, byte_off: i32) -> u32 {
    let imm7 = (((byte_off / 8) as u32) & 0x7F) << 15;
    0xA940_0000
        | imm7
        | (((rt2 as u32) & 0x1F) << 10)
        | (((rn as u32) & 0x1F) << 5)
        | ((rt as u32) & 0x1F)
}

#[inline]
fn enc_ldr64_uoff(rt: u8, rn: u8, byte_off: u32) -> u32 {
    let imm12 = ((byte_off / 8) & 0xFFF) << 10;
    0xF940_0000 | imm12 | (((rn as u32) & 0x1F) << 5) | ((rt as u32) & 0x1F)
}

#[inline]
fn enc_str64_uoff(rt: u8, rn: u8, byte_off: u32) -> u32 {
    let imm12 = ((byte_off / 8) & 0xFFF) << 10;
    0xF900_0000 | imm12 | (((rn as u32) & 0x1F) << 5) | ((rt as u32) & 0x1F)
}

#[inline]
fn enc_mov_reg(rd: u8, rm: u8, is_64: bool) -> u32 {
    if rd == 31 || rm == 31 {
        enc_add_imm64(rd, rm, 0, false)
    } else {
        let base = if is_64 { 0xAA00_03E0 } else { 0x2A00_03E0 };
        base | (((rm as u32) & 0x1F) << 16) | ((rd as u32) & 0x1F)
    }
}

fn try_enc_direct_sp_mem(is_load: bool, width: IrWidth, rt: u8, sp_off: u32) -> Option<u32> {
    let (base_op, scale): (u32, u32) = match (is_load, width) {
        (true, IrWidth::I8 | IrWidth::I1) => (0x3940_03E0, 1),
        (true, IrWidth::I16) => (0x7940_03E0, 2),
        (true, IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr) => (0xF940_03E0, 8),
        (true, _) => (0xB940_03E0, 4),
        (false, IrWidth::I8 | IrWidth::I1) => (0x3900_03E0, 1),
        (false, IrWidth::I16) => (0x7900_03E0, 2),
        (false, IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr) => (0xF900_03E0, 8),
        (false, _) => (0xB900_03E0, 4),
    };
    if (sp_off % scale) == 0 && (sp_off / scale) <= 0xFFF {
        let imm12 = (sp_off / scale) & 0xFFF;
        Some(base_op | (imm12 << 10) | ((rt as u32) & 0x1F))
    } else {
        None
    }
}

fn emit_enc_imm64(code: &mut Vec<u32>, rd: u8, imm: i64, is_64: bool) {
    let u = if is_64 {
        imm as u64
    } else {
        (imm as u32) as u64
    };
    let sf = if is_64 { 1u32 << 31 } else { 0 };
    let p0 = (u & 0xFFFF) as u32;
    code.push(sf | 0x5280_0000 | (p0 << 5) | ((rd as u32) & 0x1F));
    for hw in 1..(if is_64 { 4u32 } else { 2u32 }) {
        let part = ((u >> (hw * 16)) & 0xFFFF) as u32;
        if part != 0 {
            code.push(sf | 0x7280_0000 | (hw << 21) | (part << 5) | ((rd as u32) & 0x1F));
        }
    }
}

fn emit_enc_sp_adj(code: &mut Vec<u32>, is_sub: bool, dst: u8, mut src: u8, mut bytes: u32) {
    if bytes == 0 {
        if dst != src {
            code.push(enc_add_imm64(dst, src, 0, false));
        }
        return;
    }
    while bytes > 0 {
        if bytes >= 4096 {
            let pages = (bytes / 4096).min(0xFFF) as u16;
            code.push(if is_sub {
                enc_sub_imm64(dst, src, pages, true)
            } else {
                enc_add_imm64(dst, src, pages, true)
            });
            bytes -= (pages as u32) * 4096;
        } else {
            code.push(if is_sub {
                enc_sub_imm64(dst, src, bytes as u16, false)
            } else {
                enc_add_imm64(dst, src, bytes as u16, false)
            });
            bytes = 0;
        }
        src = dst;
    }
}

fn enc_load_val(
    code: &mut Vec<u32>,
    val: IrVal,
    plan: &FunctionRegPlan,
    scratch: u8,
    is_64: bool,
) -> u8 {
    match val {
        IrVal::Reg(vr) => match plan.loc_map.get(&vr).copied() {
            Some(PhysLoc::Reg(pr)) => pr,
            Some(PhysLoc::SpillSlot(off)) => {
                if off <= 32760 && (off % 8) == 0 {
                    code.push(enc_ldr64_uoff(scratch, 31, off));
                } else {
                    emit_enc_imm64(code, scratch, off as i64, true);
                    code.push(
                        0xF860_6BE0
                            | (((scratch as u32) & 0x1F) << 16)
                            | ((scratch as u32) & 0x1F),
                    );
                }
                scratch
            }
            None => {
                emit_enc_imm64(code, scratch, 0, is_64);
                scratch
            }
        },
        IrVal::Imm(imm) => {
            emit_enc_imm64(code, scratch, imm, is_64);
            scratch
        }
        IrVal::FrameAddr(slot_off) => {
            let off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
            emit_enc_sp_adj(code, false, scratch, 31, off);
            scratch
        }
    }
}

fn enc_store_res(code: &mut Vec<u32>, dst: IrReg, src_phys: u8, plan: &FunctionRegPlan) {
    match plan.loc_map.get(&dst).copied() {
        Some(PhysLoc::Reg(pr)) => {
            if pr != src_phys {
                code.push(enc_mov_reg(pr, src_phys, true));
            }
        }
        Some(PhysLoc::SpillSlot(off)) => {
            if off <= 32760 && (off % 8) == 0 {
                code.push(enc_str64_uoff(src_phys, 31, off));
            } else {
                let tmp = if src_phys == 16 { 17 } else { 16 };
                emit_enc_imm64(code, tmp, off as i64, true);
                code.push(
                    0xF820_6BE0 | (((tmp as u32) & 0x1F) << 16) | ((src_phys as u32) & 0x1F),
                );
            }
        }
        None => {}
    }
}

pub fn encode_arm64_function(func: &IrFunction) -> EncodedArm64Func {
    let plan = allocate_registers(func);
    let mut code: Vec<u32> = Vec::with_capacity(512);
    let mut labels: HashMap<String, usize> = HashMap::new();
    let mut fixups: Vec<BranchFixup> = Vec::new();
    let mut external_fixups: Vec<ExternalFixup> = Vec::new();

    // Prologue
    emit_enc_sp_adj(&mut code, true, 31, 31, plan.total_stack_bytes);
    code.push(enc_stp64_off(29, 30, 31, 0));
    code.push(enc_add_imm64(29, 31, 0, false));
    for (pair_i, pair) in plan.used_callee_saved.chunks(2).enumerate() {
        let off = (16 + pair_i * 16) as i32;
        if pair.len() == 2 {
            code.push(enc_stp64_off(pair[0], pair[1], 31, off));
        } else {
            code.push(enc_str64_uoff(pair[0], 31, off as u32));
        }
    }
    for a in 0..func.arg_count.min(8) {
        match plan.loc_map.get(&IrReg(a as u32)).copied() {
            Some(PhysLoc::Reg(pr)) if pr != (a as u8) => {
                code.push(enc_mov_reg(pr, a as u8, true));
            }
            Some(PhysLoc::SpillSlot(off)) if off <= 32760 && (off % 8) == 0 => {
                code.push(enc_str64_uoff(a as u8, 31, off));
            }
            _ => {}
        }
    }

    let epilogue_lbl = "__epilogue".to_string();

    for blk in &func.blocks {
        labels.insert(blk.label.clone(), code.len());
        for inst in &blk.insts {
            match inst {
                IrInst::Assign { dst, width, val } => {
                    let is64 = width.is_64();
                    let dreg = match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    };
                    match *val {
                        IrVal::Imm(imm) => emit_enc_imm64(&mut code, dreg, imm, is64),
                        IrVal::FrameAddr(slot_off) => {
                            let off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                            emit_enc_sp_adj(&mut code, false, dreg, 31, off);
                        }
                        IrVal::Reg(_) => {
                            let sreg = enc_load_val(&mut code, *val, &plan, 16, is64);
                            if sreg != dreg {
                                code.push(enc_mov_reg(dreg, sreg, is64));
                            }
                        }
                    }
                    enc_store_res(&mut code, *dst, dreg, &plan);
                }
                IrInst::GlobalAddr { dst, target } => {
                    let dreg = match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    };
                    if let Some(tva) = target.target_va() {
                        external_fixups.push(ExternalFixup {
                            insn_idx: code.len(),
                            kind: ExternalFixupKind::AdrpAdd {
                                rd: dreg,
                                target_va: tva,
                            },
                        });
                        // Placeholder `adrp xD, #0; add xD, xD, #0` patched once `base_va` is assigned
                        code.push(0x9000_0000 | ((dreg as u32) & 0x1F));
                        code.push(enc_add_imm64(dreg, dreg, 0, false));
                    } else {
                        emit_enc_imm64(&mut code, dreg, 0, true);
                    }
                    enc_store_res(&mut code, *dst, dreg, &plan);
                }
                IrInst::Alloca {
                    dst, frame_offset, ..
                } => {
                    let dreg = match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    };
                    let off = (plan.local_frame_base as i64 + (*frame_offset).max(0) as i64) as u32;
                    emit_enc_sp_adj(&mut code, false, dreg, 31, off);
                    enc_store_res(&mut code, *dst, dreg, &plan);
                }
                IrInst::BinOp {
                    op,
                    width,
                    dst,
                    lhs,
                    rhs,
                } => {
                    let is64 = width.is_64();
                    let l = enc_load_val(&mut code, *lhs, &plan, 16, is64) as u32;
                    let r = enc_load_val(&mut code, *rhs, &plan, 17, is64) as u32;
                    let d = (match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    }) as u32;

                    if width.is_float() {
                        if is64 {
                            // FMOV D0, Xl (0x9E670000); FMOV D1, Xr; FOP D0, D0, D1; FMOV Xd, D0 (0x9E660000)
                            code.push(0x9E67_0000 | (l << 5));
                            code.push(0x9E67_0001 | (r << 5));
                            let fop = match op {
                                IrBinOp::FSub | IrBinOp::Sub => 0x1E61_3800,
                                IrBinOp::FMul | IrBinOp::Mul => 0x1E61_0800,
                                IrBinOp::FDiv | IrBinOp::SDiv | IrBinOp::UDiv => 0x1E61_1800,
                                _ => 0x1E61_2800,
                            };
                            code.push(fop);
                            code.push(0x9E66_0000 | d);
                        } else {
                            // FMOV S0, Wl (0x1E270000); FMOV S1, Wr; FOP S0, S0, S1; FMOV Wd, S0 (0x1E260000)
                            code.push(0x1E27_0000 | (l << 5));
                            code.push(0x1E27_0001 | (r << 5));
                            let fop = match op {
                                IrBinOp::FSub | IrBinOp::Sub => 0x1E21_3800,
                                IrBinOp::FMul | IrBinOp::Mul => 0x1E21_0800,
                                IrBinOp::FDiv | IrBinOp::SDiv | IrBinOp::UDiv => 0x1E21_1800,
                                _ => 0x1E21_2800,
                            };
                            code.push(fop);
                            code.push(0x1E26_0000 | d);
                        }
                    } else {
                        let sf = if is64 { 1u32 << 31 } else { 0 };
                        match op {
                            IrBinOp::Add | IrBinOp::FAdd => code.push(sf | 0x0B00_0000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Sub | IrBinOp::FSub => code.push(sf | 0x4B00_0000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Mul | IrBinOp::FMul => code.push(sf | 0x1B00_7C00 | (r << 16) | (l << 5) | d),
                            IrBinOp::SDiv | IrBinOp::FDiv => code.push(sf | 0x1AC0_0C00 | (r << 16) | (l << 5) | d),
                            IrBinOp::UDiv => code.push(sf | 0x1AC0_0800 | (r << 16) | (l << 5) | d),
                            IrBinOp::SRem => {
                                code.push(sf | 0x1AC0_0C00 | (r << 16) | (l << 5) | 8);
                                code.push(sf | 0x1B00_8000 | (r << 16) | (l << 10) | (8 << 5) | d);
                            }
                            IrBinOp::URem => {
                                code.push(sf | 0x1AC0_0800 | (r << 16) | (l << 5) | 8);
                                code.push(sf | 0x1B00_8000 | (r << 16) | (l << 10) | (8 << 5) | d);
                            }
                            IrBinOp::And => code.push(sf | 0x0A00_0000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Or => code.push(sf | 0x2A00_0000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Xor => code.push(sf | 0x4A00_0000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Shl => code.push(sf | 0x1AC0_2000 | (r << 16) | (l << 5) | d),
                            IrBinOp::Lsr => code.push(sf | 0x1AC0_2400 | (r << 16) | (l << 5) | d),
                            IrBinOp::Asr => code.push(sf | 0x1AC0_2800 | (r << 16) | (l << 5) | d),
                        }
                    }
                    enc_store_res(&mut code, *dst, d as u8, &plan);
                }
                IrInst::Cast {
                    kind,
                    dst,
                    from_width,
                    to_width,
                    src,
                } => {
                    let s = enc_load_val(&mut code, *src, &plan, 16, from_width.is_64()) as u32;
                    let d = (match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    }) as u32;
                    match kind {
                        IrCastKind::SExt => {
                            if to_width.is_64() {
                                code.push(0x9340_7C00 | (s << 5) | d); // SXTW Xd, Ws
                            } else {
                                code.push(0x1300_3C00 | (s << 5) | d); // SXTH Wd, Ws
                            }
                        }
                        IrCastKind::ZExt | IrCastKind::Trunc => {
                            code.push(enc_mov_reg(d as u8, s as u8, false)); // MOV Wd, Ws (zero-extends to 64b)
                        }
                        IrCastKind::IntToFloat => {
                            if to_width.is_64() {
                                code.push(0x1E62_0000 | (s << 5)); // SCVTF D0, Ws
                                code.push(0x9E66_0000 | d); // FMOV Xd, D0
                            } else {
                                code.push(0x1E22_0000 | (s << 5)); // SCVTF S0, Ws
                                code.push(0x1E26_0000 | d); // FMOV Wd, S0
                            }
                        }
                        IrCastKind::FloatToInt => {
                            if from_width.is_64() {
                                code.push(0x9E67_0000 | (s << 5)); // FMOV D0, Xs
                                code.push(0x1E78_0000 | d); // FCVTZS Wd, D0
                            } else {
                                code.push(0x1E27_0000 | (s << 5)); // FMOV S0, Ws
                                code.push(0x1E38_0000 | d); // FCVTZS Wd, S0
                            }
                        }
                    }
                    enc_store_res(&mut code, *dst, d as u8, &plan);
                }
                IrInst::Load { dst, width, addr } => {
                    let d = match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 17,
                    };
                    if let IrVal::FrameAddr(slot_off) = *addr {
                        let sp_off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                        if let Some(direct_w) = try_enc_direct_sp_mem(true, *width, d, sp_off) {
                            code.push(direct_w);
                            enc_store_res(&mut code, *dst, d, &plan);
                            continue;
                        }
                    }
                    let a = enc_load_val(&mut code, *addr, &plan, 16, true) as u32;
                    let op = match width {
                        IrWidth::I8 | IrWidth::I1 => 0x3940_0000,
                        IrWidth::I16 => 0x7940_0000,
                        IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr => 0xF940_0000,
                        _ => 0xB940_0000,
                    };
                    code.push(op | (a << 5) | (d as u32));
                    enc_store_res(&mut code, *dst, d, &plan);
                }
                IrInst::Store { width, addr, val } => {
                    let v = enc_load_val(&mut code, *val, &plan, 17, width.is_64());
                    if let IrVal::FrameAddr(slot_off) = *addr {
                        let sp_off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                        if let Some(direct_w) = try_enc_direct_sp_mem(false, *width, v, sp_off) {
                            code.push(direct_w);
                            continue;
                        }
                    }
                    let a = enc_load_val(&mut code, *addr, &plan, 16, true) as u32;
                    let op = match width {
                        IrWidth::I8 | IrWidth::I1 => 0x3900_0000,
                        IrWidth::I16 => 0x7900_0000,
                        IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr => 0xF900_0000,
                        _ => 0xB900_0000,
                    };
                    code.push(op | (a << 5) | (v as u32));
                }
                IrInst::Cmp {
                    op,
                    width,
                    dst,
                    lhs,
                    rhs,
                } => {
                    let is64 = width.is_64();
                    let l = enc_load_val(&mut code, *lhs, &plan, 16, is64) as u32;
                    let r = enc_load_val(&mut code, *rhs, &plan, 17, is64) as u32;
                    let d = (match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    }) as u32;

                    if width.is_float() {
                        if is64 {
                            code.push(0x9E67_0000 | (l << 5));
                            code.push(0x9E67_0001 | (r << 5));
                            code.push(0x1E61_2000); // FCMP D0, D1
                        } else {
                            code.push(0x1E27_0000 | (l << 5));
                            code.push(0x1E27_0001 | (r << 5));
                            code.push(0x1E21_2000); // FCMP S0, S1
                        }
                    } else {
                        let sf = if is64 { 1u32 << 31 } else { 0 };
                        code.push(sf | 0x6B00_001F | (r << 16) | (l << 5));
                    }
                    let inv_cond: u32 = match op {
                        IrCmpOp::Eq | IrCmpOp::FEq => 0x1,
                        IrCmpOp::Ne => 0x0,
                        IrCmpOp::Slt => 0xA,
                        IrCmpOp::Sle => 0xC,
                        IrCmpOp::Ult | IrCmpOp::FLt => 0x2,
                        IrCmpOp::Ule | IrCmpOp::FLe => 0x8,
                    };
                    code.push(0x1A9F_07E0 | (inv_cond << 12) | d);
                    enc_store_res(&mut code, *dst, d as u8, &plan);
                }
                IrInst::Select {
                    dst,
                    width,
                    cond,
                    true_val,
                    false_val,
                } => {
                    let is64 = width.is_64();
                    let c = enc_load_val(&mut code, *cond, &plan, 8, false) as u32;
                    // `cmp wC, #0` (`subs wzr, wC, #0` = `0x7100_001F | (c << 5)`)
                    code.push(0x7100_001F | (c << 5));
                    let t = enc_load_val(&mut code, *true_val, &plan, 16, is64) as u32;
                    let f = enc_load_val(&mut code, *false_val, &plan, 17, is64) as u32;
                    let d = (match plan.loc_map.get(dst).copied() {
                        Some(PhysLoc::Reg(pr)) => pr,
                        _ => 16,
                    }) as u32;
                    let sf = if is64 { 1u32 << 31 } else { 0 };
                    // `csel Rd, Rt, Rf, ne` (`cond = 1` -> `0x1A80_1000 | sf | (f << 16) | (t << 5) | d`)
                    code.push(sf | 0x1A80_1000 | (f << 16) | (t << 5) | d);
                    enc_store_res(&mut code, *dst, d as u8, &plan);
                }
                IrInst::CallNative {
                    dst, callee, args, ..
                } => {
                    for (ai, (aval, aw)) in args.iter().take(8).enumerate() {
                        let sreg = enc_load_val(&mut code, *aval, &plan, 16, aw.is_64());
                        if sreg != (ai as u8) {
                            code.push(enc_mov_reg(ai as u8, sreg, true));
                        }
                    }
                    match callee {
                        CallCallee::Direct(target) => {
                            if let Some(tva) = target.target_va() {
                                external_fixups.push(ExternalFixup {
                                    insn_idx: code.len(),
                                    kind: ExternalFixupKind::BlCall { target_va: tva },
                                });
                                code.push(0x9400_0000); // Patched to `BL #plt_va` once `base_va` is known!
                            } else {
                                code.push(0xD503_201F); // NOP if unresolved placeholder
                            }
                        }
                        CallCallee::Indirect(ptr_val) => {
                            let preg = enc_load_val(&mut code, *ptr_val, &plan, 16, true) as u32;
                            code.push(0xD63F_0000 | (preg << 5)); // BLR Xpreg
                        }
                    }
                    if let Some(d) = dst {
                        enc_store_res(&mut code, *d, 0, &plan);
                    }
                }
                IrInst::Jump { target_label } => {
                    fixups.push(BranchFixup {
                        insn_idx: code.len(),
                        target_label: target_label.clone(),
                        kind: BranchFixupKind::UncondB,
                    });
                    code.push(0x1400_0000);
                }
                IrInst::CondJump {
                    cond,
                    true_label,
                    false_label,
                } => {
                    let creg = enc_load_val(&mut code, *cond, &plan, 16, false);
                    fixups.push(BranchFixup {
                        insn_idx: code.len(),
                        target_label: true_label.clone(),
                        kind: BranchFixupKind::Cbnz32(creg),
                    });
                    code.push(0x3500_0000 | ((creg as u32) & 0x1F));
                    fixups.push(BranchFixup {
                        insn_idx: code.len(),
                        target_label: false_label.clone(),
                        kind: BranchFixupKind::UncondB,
                    });
                    code.push(0x1400_0000);
                }
                IrInst::Ret { val, width } => {
                    if let Some(v) = val {
                        let rreg = enc_load_val(&mut code, *v, &plan, 0, width.is_64());
                        if rreg != 0 {
                            code.push(enc_mov_reg(0, rreg, true));
                        }
                    }
                    fixups.push(BranchFixup {
                        insn_idx: code.len(),
                        target_label: epilogue_lbl.clone(),
                        kind: BranchFixupKind::UncondB,
                    });
                    code.push(0x1400_0000);
                }
            }
        }
    }

    // Epilogue
    labels.insert(epilogue_lbl.clone(), code.len());
    for (pair_i, pair) in plan.used_callee_saved.chunks(2).enumerate() {
        let off = (16 + pair_i * 16) as i32;
        if pair.len() == 2 {
            code.push(enc_ldp64_off(pair[0], pair[1], 31, off));
        } else {
            code.push(enc_ldr64_uoff(pair[0], 31, off as u32));
        }
    }
    code.push(enc_ldp64_off(29, 30, 31, 0));
    emit_enc_sp_adj(&mut code, false, 31, 31, plan.total_stack_bytes);
    code.push(0xD65F_03C0); // RET

    // Pass 2: Resolve intra-function branch targets
    let epi_idx = labels.get(&epilogue_lbl).copied().unwrap_or(code.len() - 1);
    for fx in fixups {
        let tgt_idx = labels.get(&fx.target_label).copied().unwrap_or(epi_idx);
        let delta = (tgt_idx as isize) - (fx.insn_idx as isize);
        match fx.kind {
            BranchFixupKind::UncondB => {
                let imm26 = (delta as i32 as u32) & 0x03FF_FFFF;
                code[fx.insn_idx] = 0x1400_0000 | imm26;
            }
            BranchFixupKind::Cbnz32(rt) => {
                let imm19 = (delta as i32 as u32) & 0x0007_FFFF;
                code[fx.insn_idx] = 0x3500_0000 | (imm19 << 5) | ((rt as u32) & 0x1F);
            }
        }
    }

    EncodedArm64Func {
        name: func.name.clone(),
        origin_va: func.origin_va,
        words: code,
        external_fixups,
    }
}

pub fn encode_arm64_module(module: &IrModule) -> Vec<EncodedArm64Func> {
    module
        .functions
        .iter()
        .map(encode_arm64_function)
        .collect()
}
