//! Native ARM64 (`AArch64`) GNU/Clang Assembly Source Emitter (`NEP-IR` v1.0 -> `.s`).
//! Emits clean AAPCS64 assembly with direct `[sp, #imm]` stack-slot addressing, authentic
//! external PLT calls (`bl fopen`, `bl strcpy`), `adrp + add :lo12:` global symbol references,
//! IEEE-754 scalar floating-point instructions, and live-interval recycled physical registers.

use crate::arm64_codegen::reg_alloc::{
    allocate_registers, reg_name_32, reg_name_64, FunctionRegPlan, PhysLoc,
};
use crate::ir::types::{
    CallCallee, IrBinOp, IrCastKind, IrCmpOp, IrFunction, IrInst, IrModule, IrReg, IrVal, IrWidth,
};

fn emit_mov_imm64(out: &mut String, reg_idx: u8, imm: i64, is_64: bool) {
    let u = if is_64 {
        imm as u64
    } else {
        (imm as u32) as u64
    };
    let rname = if is_64 {
        reg_name_64(reg_idx)
    } else {
        reg_name_32(reg_idx)
    };
    if u == 0 {
        out.push_str(&format!("    mov     {}, #0\n", rname));
        return;
    }
    let p0 = (u & 0xFFFF) as u16;
    let p1 = ((u >> 16) & 0xFFFF) as u16;
    let p2 = ((u >> 32) & 0xFFFF) as u16;
    let p3 = ((u >> 48) & 0xFFFF) as u16;

    out.push_str(&format!("    movz    {}, #0x{:x}\n", rname, p0));
    if p1 != 0 {
        out.push_str(&format!("    movk    {}, #0x{:x}, lsl #16\n", rname, p1));
    }
    if is_64 && p2 != 0 {
        out.push_str(&format!("    movk    {}, #0x{:x}, lsl #32\n", rname, p2));
    }
    if is_64 && p3 != 0 {
        out.push_str(&format!("    movk    {}, #0x{:x}, lsl #48\n", rname, p3));
    }
}

fn emit_sp_add_sub(out: &mut String, mnemonic: &str, dst: &str, src: &str, mut bytes: u32) {
    if bytes == 0 {
        if dst != src {
            out.push_str(&format!("    mov     {}, {}\n", dst, src));
        }
        return;
    }
    let mut cur_src = src;
    while bytes > 0 {
        if bytes >= 4096 {
            let pages = (bytes / 4096).min(0xFFF);
            out.push_str(&format!(
                "    {}     {}, {}, #0x{:x}, lsl #12\n",
                mnemonic, dst, cur_src, pages
            ));
            bytes -= pages * 4096;
        } else {
            out.push_str(&format!(
                "    {}     {}, {}, #0x{:x}\n",
                mnemonic, dst, cur_src, bytes
            ));
            bytes = 0;
        }
        cur_src = dst;
    }
}

fn load_operand_into_reg(
    out: &mut String,
    val: IrVal,
    plan: &FunctionRegPlan,
    scratch_reg: u8,
    is_64: bool,
) -> u8 {
    match val {
        IrVal::Reg(vr) => match plan.loc_map.get(&vr).copied() {
            Some(PhysLoc::Reg(pr)) => pr,
            Some(PhysLoc::SpillSlot(off)) => {
                if off <= 32760 && (off % 8) == 0 {
                    out.push_str(&format!(
                        "    ldr     {}, [sp, #0x{:x}]\n",
                        reg_name_64(scratch_reg),
                        off
                    ));
                } else {
                    emit_mov_imm64(out, scratch_reg, off as i64, true);
                    out.push_str(&format!(
                        "    ldr     {}, [sp, {}]\n",
                        reg_name_64(scratch_reg),
                        reg_name_64(scratch_reg)
                    ));
                }
                scratch_reg
            }
            None => {
                emit_mov_imm64(out, scratch_reg, 0, is_64);
                scratch_reg
            }
        },
        IrVal::Imm(imm) => {
            emit_mov_imm64(out, scratch_reg, imm, is_64);
            scratch_reg
        }
        IrVal::FrameAddr(slot_off) => {
            let off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
            emit_sp_add_sub(out, "add", reg_name_64(scratch_reg), "sp", off);
            scratch_reg
        }
    }
}

fn store_reg_to_dst(out: &mut String, dst: IrReg, src_phys: u8, plan: &FunctionRegPlan) {
    match plan.loc_map.get(&dst).copied() {
        Some(PhysLoc::Reg(pr)) => {
            if pr != src_phys {
                out.push_str(&format!(
                    "    mov     {}, {}\n",
                    reg_name_64(pr),
                    reg_name_64(src_phys)
                ));
            }
        }
        Some(PhysLoc::SpillSlot(off)) => {
            if off <= 32760 && (off % 8) == 0 {
                out.push_str(&format!(
                    "    str     {}, [sp, #0x{:x}]\n",
                    reg_name_64(src_phys),
                    off
                ));
            } else {
                let addr_tmp = if src_phys == 16 { 17 } else { 16 };
                emit_mov_imm64(out, addr_tmp, off as i64, true);
                out.push_str(&format!(
                    "    str     {}, [sp, {}]\n",
                    reg_name_64(src_phys),
                    reg_name_64(addr_tmp)
                ));
            }
        }
        None => {}
    }
}

#[inline]
fn dst_target_reg(dst: IrReg, plan: &FunctionRegPlan, fallback_scratch: u8) -> u8 {
    match plan.loc_map.get(&dst).copied() {
        Some(PhysLoc::Reg(pr)) => pr,
        _ => fallback_scratch,
    }
}

fn can_direct_sp_offset(width: IrWidth, sp_off: u32) -> bool {
    let scale: u32 = match width {
        IrWidth::I8 | IrWidth::I1 => 1,
        IrWidth::I16 => 2,
        IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr => 8,
        _ => 4,
    };
    (sp_off % scale) == 0 && (sp_off / scale) <= 0xFFF
}

pub fn emit_arm64_function_asm(func: &IrFunction) -> String {
    let plan = allocate_registers(func);
    let mut s = String::with_capacity(8192);

    s.push_str(&format!(
        "// ----------------------------------------------------------------------------\n\
         // Upgraded Native ARM64 Function: {} (origin_va=0x{:x}, save_area={}B, stack={}B)\n\
         // ----------------------------------------------------------------------------\n",
        func.name, func.origin_va, plan.save_area_bytes, plan.total_stack_bytes
    ));
    s.push_str(&format!("    .global {}\n", func.name));
    s.push_str(&format!("    .type {}, %function\n", func.name));
    s.push_str(&format!("{}:\n", func.name));

    // Prologue
    emit_sp_add_sub(&mut s, "sub", "sp", "sp", plan.total_stack_bytes);
    s.push_str("    stp     x29, x30, [sp]\n");
    s.push_str("    mov     x29, sp\n");
    for (pair_i, pair) in plan.used_callee_saved.chunks(2).enumerate() {
        let off = 16 + pair_i * 16;
        if pair.len() == 2 {
            s.push_str(&format!(
                "    stp     {}, {}, [sp, #0x{:x}]\n",
                reg_name_64(pair[0]),
                reg_name_64(pair[1]),
                off
            ));
        } else {
            s.push_str(&format!(
                "    str     {}, [sp, #0x{:x}]\n",
                reg_name_64(pair[0]),
                off
            ));
        }
    }

    for a in 0..func.arg_count.min(8) {
        let areg = IrReg(a as u32);
        match plan.loc_map.get(&areg).copied() {
            Some(PhysLoc::Reg(pr)) if pr != (a as u8) => {
                s.push_str(&format!(
                    "    mov     {}, {}\n",
                    reg_name_64(pr),
                    reg_name_64(a as u8)
                ));
            }
            Some(PhysLoc::SpillSlot(off)) if off <= 32760 && (off % 8) == 0 => {
                s.push_str(&format!(
                    "    str     {}, [sp, #0x{:x}]\n",
                    reg_name_64(a as u8),
                    off
                ));
            }
            _ => {}
        }
    }

    let epilogue_lbl = format!(".L_epilogue_{}", func.name);

    for blk in &func.blocks {
        s.push_str(&format!(".{}_{}:\n", func.name, blk.label));
        for inst in &blk.insts {
            match inst {
                IrInst::Assign { dst, width, val } => {
                    let is64 = width.is_64();
                    let dreg = dst_target_reg(*dst, &plan, 16);
                    match *val {
                        IrVal::Imm(imm) => emit_mov_imm64(&mut s, dreg, imm, is64),
                        IrVal::FrameAddr(slot_off) => {
                            let off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                            emit_sp_add_sub(&mut s, "add", reg_name_64(dreg), "sp", off);
                        }
                        IrVal::Reg(_) => {
                            let sreg = load_operand_into_reg(&mut s, *val, &plan, 16, is64);
                            if sreg != dreg {
                                let (dn, sn) = if is64 {
                                    (reg_name_64(dreg), reg_name_64(sreg))
                                } else {
                                    (reg_name_32(dreg), reg_name_32(sreg))
                                };
                                s.push_str(&format!("    mov     {}, {}\n", dn, sn));
                            }
                        }
                    }
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::GlobalAddr { dst, target } => {
                    let dreg = dst_target_reg(*dst, &plan, 16);
                    let sym = target.symbol_name();
                    s.push_str(&format!("    adrp    {}, {}\n", reg_name_64(dreg), sym));
                    s.push_str(&format!(
                        "    add     {}, {}, :lo12:{}\n",
                        reg_name_64(dreg),
                        reg_name_64(dreg),
                        sym
                    ));
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::Alloca {
                    dst, frame_offset, ..
                } => {
                    let dreg = dst_target_reg(*dst, &plan, 16);
                    let off = (plan.local_frame_base as i64 + (*frame_offset).max(0) as i64) as u32;
                    emit_sp_add_sub(&mut s, "add", reg_name_64(dreg), "sp", off);
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::BinOp {
                    op,
                    width,
                    dst,
                    lhs,
                    rhs,
                } => {
                    let is64 = width.is_64();
                    let lreg = load_operand_into_reg(&mut s, *lhs, &plan, 16, is64);
                    let rreg = load_operand_into_reg(&mut s, *rhs, &plan, 17, is64);
                    let dreg = dst_target_reg(*dst, &plan, 16);

                    if width.is_float() {
                        let fmnem = match op {
                            IrBinOp::FSub | IrBinOp::Sub => "fsub",
                            IrBinOp::FMul | IrBinOp::Mul => "fmul",
                            IrBinOp::FDiv | IrBinOp::SDiv | IrBinOp::UDiv => "fdiv",
                            _ => "fadd",
                        };
                        if is64 {
                            s.push_str(&format!("    fmov    d0, {}\n", reg_name_64(lreg)));
                            s.push_str(&format!("    fmov    d1, {}\n", reg_name_64(rreg)));
                            s.push_str(&format!("    {}    d0, d0, d1\n", fmnem));
                            s.push_str(&format!("    fmov    {}, d0\n", reg_name_64(dreg)));
                        } else {
                            s.push_str(&format!("    fmov    s0, {}\n", reg_name_32(lreg)));
                            s.push_str(&format!("    fmov    s1, {}\n", reg_name_32(rreg)));
                            s.push_str(&format!("    {}    s0, s0, s1\n", fmnem));
                            s.push_str(&format!("    fmov    {}, s0\n", reg_name_32(dreg)));
                        }
                    } else {
                        let (dn, ln, rn) = if is64 {
                            (reg_name_64(dreg), reg_name_64(lreg), reg_name_64(rreg))
                        } else {
                            (reg_name_32(dreg), reg_name_32(lreg), reg_name_32(rreg))
                        };
                        match op {
                            IrBinOp::Add | IrBinOp::FAdd => s.push_str(&format!("    add     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Sub | IrBinOp::FSub => s.push_str(&format!("    sub     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Mul | IrBinOp::FMul => s.push_str(&format!("    mul     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::SDiv | IrBinOp::FDiv => s.push_str(&format!("    sdiv    {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::UDiv => s.push_str(&format!("    udiv    {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::SRem => {
                                let q = if is64 { "x8" } else { "w8" };
                                s.push_str(&format!("    sdiv    {}, {}, {}\n", q, ln, rn));
                                s.push_str(&format!("    msub    {}, {}, {}, {}\n", dn, q, rn, ln));
                            }
                            IrBinOp::URem => {
                                let q = if is64 { "x8" } else { "w8" };
                                s.push_str(&format!("    udiv    {}, {}, {}\n", q, ln, rn));
                                s.push_str(&format!("    msub    {}, {}, {}, {}\n", dn, q, rn, ln));
                            }
                            IrBinOp::And => s.push_str(&format!("    and     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Or => s.push_str(&format!("    orr     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Xor => s.push_str(&format!("    eor     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Shl => s.push_str(&format!("    lsl     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Lsr => s.push_str(&format!("    lsr     {}, {}, {}\n", dn, ln, rn)),
                            IrBinOp::Asr => s.push_str(&format!("    asr     {}, {}, {}\n", dn, ln, rn)),
                        }
                    }
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::Cast {
                    kind,
                    dst,
                    from_width,
                    to_width,
                    src,
                } => {
                    let sreg = load_operand_into_reg(&mut s, *src, &plan, 16, from_width.is_64());
                    let dreg = dst_target_reg(*dst, &plan, 16);
                    match kind {
                        IrCastKind::SExt => {
                            if to_width.is_64() {
                                s.push_str(&format!(
                                    "    sxtw    {}, {}\n",
                                    reg_name_64(dreg),
                                    reg_name_32(sreg)
                                ));
                            } else {
                                s.push_str(&format!(
                                    "    sxth    {}, {}\n",
                                    reg_name_32(dreg),
                                    reg_name_32(sreg)
                                ));
                            }
                        }
                        IrCastKind::ZExt | IrCastKind::Trunc => {
                            if dreg != sreg || !to_width.is_64() {
                                s.push_str(&format!(
                                    "    mov     {}, {}\n",
                                    reg_name_32(dreg),
                                    reg_name_32(sreg)
                                ));
                            }
                        }
                        IrCastKind::IntToFloat => {
                            if to_width.is_64() {
                                s.push_str(&format!("    scvtf   d0, {}\n", reg_name_32(sreg)));
                                s.push_str(&format!("    fmov    {}, d0\n", reg_name_64(dreg)));
                            } else {
                                s.push_str(&format!("    scvtf   s0, {}\n", reg_name_32(sreg)));
                                s.push_str(&format!("    fmov    {}, s0\n", reg_name_32(dreg)));
                            }
                        }
                        IrCastKind::FloatToInt => {
                            if from_width.is_64() {
                                s.push_str(&format!("    fmov    d0, {}\n", reg_name_64(sreg)));
                                s.push_str(&format!("    fcvtzs  {}, d0\n", reg_name_32(dreg)));
                            } else {
                                s.push_str(&format!("    fmov    s0, {}\n", reg_name_32(sreg)));
                                s.push_str(&format!("    fcvtzs  {}, s0\n", reg_name_32(dreg)));
                            }
                        }
                    }
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::Load { dst, width, addr } => {
                    let dreg = dst_target_reg(*dst, &plan, 17);
                    let (mnem, dname) = match width {
                        IrWidth::I8 | IrWidth::I1 => ("ldrb", reg_name_32(dreg)),
                        IrWidth::I16 => ("ldrh", reg_name_32(dreg)),
                        IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr => ("ldr", reg_name_64(dreg)),
                        _ => ("ldr", reg_name_32(dreg)),
                    };
                    if let IrVal::FrameAddr(slot_off) = *addr {
                        let sp_off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                        if can_direct_sp_offset(*width, sp_off) {
                            s.push_str(&format!("    {:<7} {}, [sp, #0x{:x}]\n", mnem, dname, sp_off));
                            store_reg_to_dst(&mut s, *dst, dreg, &plan);
                            continue;
                        }
                    }
                    let areg = load_operand_into_reg(&mut s, *addr, &plan, 16, true);
                    s.push_str(&format!("    {:<7} {}, [{}]\n", mnem, dname, reg_name_64(areg)));
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::Store { width, addr, val } => {
                    let vreg = load_operand_into_reg(&mut s, *val, &plan, 17, width.is_64());
                    let (mnem, vname) = match width {
                        IrWidth::I8 | IrWidth::I1 => ("strb", reg_name_32(vreg)),
                        IrWidth::I16 => ("strh", reg_name_32(vreg)),
                        IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr => ("str", reg_name_64(vreg)),
                        _ => ("str", reg_name_32(vreg)),
                    };
                    if let IrVal::FrameAddr(slot_off) = *addr {
                        let sp_off = (plan.local_frame_base as i64 + slot_off.max(0) as i64) as u32;
                        if can_direct_sp_offset(*width, sp_off) {
                            s.push_str(&format!("    {:<7} {}, [sp, #0x{:x}]\n", mnem, vname, sp_off));
                            continue;
                        }
                    }
                    let areg = load_operand_into_reg(&mut s, *addr, &plan, 16, true);
                    s.push_str(&format!("    {:<7} {}, [{}]\n", mnem, vname, reg_name_64(areg)));
                }
                IrInst::Cmp {
                    op,
                    width,
                    dst,
                    lhs,
                    rhs,
                } => {
                    let is64 = width.is_64();
                    let lreg = load_operand_into_reg(&mut s, *lhs, &plan, 16, is64);
                    let rreg = load_operand_into_reg(&mut s, *rhs, &plan, 17, is64);
                    let dreg = dst_target_reg(*dst, &plan, 16);

                    if width.is_float() {
                        if is64 {
                            s.push_str(&format!("    fmov    d0, {}\n", reg_name_64(lreg)));
                            s.push_str(&format!("    fmov    d1, {}\n", reg_name_64(rreg)));
                            s.push_str("    fcmp    d0, d1\n");
                        } else {
                            s.push_str(&format!("    fmov    s0, {}\n", reg_name_32(lreg)));
                            s.push_str(&format!("    fmov    s1, {}\n", reg_name_32(rreg)));
                            s.push_str("    fcmp    s0, s1\n");
                        }
                    } else if is64 {
                        s.push_str(&format!(
                            "    cmp     {}, {}\n",
                            reg_name_64(lreg),
                            reg_name_64(rreg)
                        ));
                    } else {
                        s.push_str(&format!(
                            "    cmp     {}, {}\n",
                            reg_name_32(lreg),
                            reg_name_32(rreg)
                        ));
                    }
                    let cstr = match op {
                        IrCmpOp::Eq | IrCmpOp::FEq => "eq",
                        IrCmpOp::Ne => "ne",
                        IrCmpOp::Slt => "lt",
                        IrCmpOp::Sle => "le",
                        IrCmpOp::Ult | IrCmpOp::FLt => "lo",
                        IrCmpOp::Ule | IrCmpOp::FLe => "ls",
                    };
                    s.push_str(&format!("    cset    {}, {}\n", reg_name_32(dreg), cstr));
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::Select {
                    dst,
                    width,
                    cond,
                    true_val,
                    false_val,
                } => {
                    let is64 = width.is_64();
                    let creg = load_operand_into_reg(&mut s, *cond, &plan, 8, false);
                    s.push_str(&format!("    cmp     {}, #0\n", reg_name_32(creg)));
                    let treg = load_operand_into_reg(&mut s, *true_val, &plan, 16, is64);
                    let freg = load_operand_into_reg(&mut s, *false_val, &plan, 17, is64);
                    let dreg = dst_target_reg(*dst, &plan, 16);
                    if is64 {
                        s.push_str(&format!(
                            "    csel    {}, {}, {}, ne\n",
                            reg_name_64(dreg),
                            reg_name_64(treg),
                            reg_name_64(freg)
                        ));
                    } else {
                        s.push_str(&format!(
                            "    csel    {}, {}, {}, ne\n",
                            reg_name_32(dreg),
                            reg_name_32(treg),
                            reg_name_32(freg)
                        ));
                    }
                    store_reg_to_dst(&mut s, *dst, dreg, &plan);
                }
                IrInst::CallNative {
                    dst, callee, args, ..
                } => {
                    for (ai, (aval, aw)) in args.iter().take(8).enumerate() {
                        let sreg = load_operand_into_reg(&mut s, *aval, &plan, 16, aw.is_64());
                        if sreg != (ai as u8) {
                            s.push_str(&format!(
                                "    mov     {}, {}\n",
                                reg_name_64(ai as u8),
                                reg_name_64(sreg)
                            ));
                        }
                    }
                    match callee {
                        CallCallee::Direct(target) => {
                            s.push_str(&format!("    bl      {}\n", target.symbol_name()));
                        }
                        CallCallee::Indirect(ptr_val) => {
                            let preg = load_operand_into_reg(&mut s, *ptr_val, &plan, 16, true);
                            s.push_str(&format!("    blr     {}\n", reg_name_64(preg)));
                        }
                    }
                    if let Some(d) = dst {
                        store_reg_to_dst(&mut s, *d, 0, &plan);
                    }
                }
                IrInst::Jump { target_label } => {
                    s.push_str(&format!("    b       .{}_{}\n", func.name, target_label));
                }
                IrInst::CondJump {
                    cond,
                    true_label,
                    false_label,
                } => {
                    let creg = load_operand_into_reg(&mut s, *cond, &plan, 16, false);
                    s.push_str(&format!(
                        "    cbnz    {}, .{}_{}\n",
                        reg_name_32(creg),
                        func.name,
                        true_label
                    ));
                    s.push_str(&format!("    b       .{}_{}\n", func.name, false_label));
                }
                IrInst::Ret { val, width } => {
                    if let Some(v) = val {
                        let rreg = load_operand_into_reg(&mut s, *v, &plan, 0, width.is_64());
                        if rreg != 0 {
                            s.push_str(&format!("    mov     x0, {}\n", reg_name_64(rreg)));
                        }
                    }
                    s.push_str(&format!("    b       {}\n", epilogue_lbl));
                }
            }
        }
    }

    // Epilogue
    s.push_str(&format!("{}:\n", epilogue_lbl));
    for (pair_i, pair) in plan.used_callee_saved.chunks(2).enumerate() {
        let off = 16 + pair_i * 16;
        if pair.len() == 2 {
            s.push_str(&format!(
                "    ldp     {}, {}, [sp, #0x{:x}]\n",
                reg_name_64(pair[0]),
                reg_name_64(pair[1]),
                off
            ));
        } else {
            s.push_str(&format!(
                "    ldr     {}, [sp, #0x{:x}]\n",
                reg_name_64(pair[0]),
                off
            ));
        }
    }
    s.push_str("    ldp     x29, x30, [sp]\n");
    emit_sp_add_sub(&mut s, "add", "sp", "sp", plan.total_stack_bytes);
    s.push_str("    ret\n");
    s.push_str(&format!("    .size {}, .-{}\n\n", func.name, func.name));
    s
}

pub fn emit_arm64_module_asm(module: &IrModule) -> String {
    let mut out = String::with_capacity(32768);
    out.push_str("// ============================================================================\n");
    out.push_str("// Native ARM64 (AArch64) Assembly Upgraded from NEP-IR v1.0\n");
    out.push_str(&format!("// Module: {}\n", module.module_name));
    out.push_str("// ABI   : AAPCS64 (Android arm64-v8a)\n");
    out.push_str("// ============================================================================\n\n");
    out.push_str(".arch armv8-a\n.text\n.align 2\n\n");

    for func in &module.functions {
        out.push_str(&emit_arm64_function_asm(func));
    }
    out
}
