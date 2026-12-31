//! Structured C Pseudocode Emitter for `NEP-IR` v1.0 & OLLVM CFF Recovery.

use crate::ir::types::{
    CallCallee, IrBinOp, IrBlock, IrCastKind, IrCmpOp, IrFunction, IrInst, IrModule, IrReg, IrVal,
    IrWidth,
};
use crate::pseudocode::cfg_structurer::{compute_structure_hints, FunctionStructureHints};
use crate::recovery::ollvm_cff_recover::OllvmCffReport;
use std::collections::BTreeMap;

fn fmt_val(v: IrVal) -> String {
    match v {
        IrVal::Reg(r) => format!("v{}", r.0),
        IrVal::Imm(i) => {
            if (-1024..=1024).contains(&i) {
                format!("{}", i)
            } else {
                format!("0x{:x}ULL", i as u64)
            }
        }
        IrVal::FrameAddr(off) => format!("((uintptr_t)&local_frame[0x{:x}])", off.max(0)),
    }
}

fn emit_c_block(
    out: &mut String,
    blk: &IrBlock,
    next_lbl: Option<&str>,
    hints: &FunctionStructureHints,
) {
    if blk.id == 0 || hints.referenced_labels.contains(&blk.label) {
        out.push_str(&format!("{}:\n", blk.label));
    }
    for inst in &blk.insts {
        match inst {
            IrInst::Assign { dst, width, val } => {
                out.push_str(&format!(
                    "    v{} = ({})({});\n",
                    dst.0,
                    width.c_type(),
                    fmt_val(*val)
                ));
            }
            IrInst::GlobalAddr { dst, target } => {
                out.push_str(&format!(
                    "    v{} = (uintptr_t)(&{});\n",
                    dst.0,
                    target.symbol_name()
                ));
            }
            IrInst::Alloca {
                dst,
                byte_size,
                frame_offset,
            } => {
                out.push_str(&format!(
                    "    v{} = (uintptr_t)&local_frame[0x{:x}]; /* alloca {}B */\n",
                    dst.0,
                    (*frame_offset).max(0),
                    byte_size
                ));
            }
            IrInst::BinOp {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let op_s = match op {
                    IrBinOp::Add | IrBinOp::FAdd => "+",
                    IrBinOp::Sub | IrBinOp::FSub => "-",
                    IrBinOp::Mul | IrBinOp::FMul => "*",
                    IrBinOp::SDiv | IrBinOp::UDiv | IrBinOp::FDiv => "/",
                    IrBinOp::SRem | IrBinOp::URem => "%",
                    IrBinOp::And => "&",
                    IrBinOp::Or => "|",
                    IrBinOp::Xor => "^",
                    IrBinOp::Shl => "<<",
                    IrBinOp::Lsr | IrBinOp::Asr => ">>",
                };
                out.push_str(&format!(
                    "    v{} = ({})({} {} {});\n",
                    dst.0,
                    width.c_type(),
                    fmt_val(*lhs),
                    op_s,
                    fmt_val(*rhs)
                ));
            }
            IrInst::Cast {
                kind,
                dst,
                to_width,
                src,
                ..
            } => {
                let cast_ty = match kind {
                    IrCastKind::SExt if to_width.is_64() => "int64_t)(int32_t",
                    IrCastKind::SExt => "int32_t)(int16_t",
                    _ => to_width.c_type(),
                };
                out.push_str(&format!("    v{} = ({})({});\n", dst.0, cast_ty, fmt_val(*src)));
            }
            IrInst::Load { dst, width, addr } => {
                out.push_str(&format!(
                    "    v{} = *(const {} *)((uintptr_t){});\n",
                    dst.0,
                    width.c_type(),
                    fmt_val(*addr)
                ));
            }
            IrInst::Store { width, addr, val } => {
                out.push_str(&format!(
                    "    *({} *)((uintptr_t){}) = ({})({});\n",
                    width.c_type(),
                    fmt_val(*addr),
                    width.c_type(),
                    fmt_val(*val)
                ));
            }
            IrInst::Cmp {
                op, dst, lhs, rhs, ..
            } => {
                let cop = match op {
                    IrCmpOp::Eq | IrCmpOp::FEq => "==",
                    IrCmpOp::Ne => "!=",
                    IrCmpOp::Slt | IrCmpOp::Ult | IrCmpOp::FLt => "<",
                    IrCmpOp::Sle | IrCmpOp::Ule | IrCmpOp::FLe => "<=",
                };
                out.push_str(&format!(
                    "    v{} = ({} {} {}) ? 1U : 0U;\n",
                    dst.0,
                    fmt_val(*lhs),
                    cop,
                    fmt_val(*rhs)
                ));
            }
            IrInst::Select {
                dst,
                width,
                cond,
                true_val,
                false_val,
            } => {
                out.push_str(&format!(
                    "    v{} = ({})({}) ? ({})({}) : ({})({});\n",
                    dst.0,
                    width.c_type(),
                    fmt_val(*cond),
                    width.c_type(),
                    fmt_val(*true_val),
                    width.c_type(),
                    fmt_val(*false_val)
                ));
            }
            IrInst::CallNative {
                dst, callee, args, ..
            } => {
                let arg_s: Vec<String> = args.iter().map(|(v, _)| fmt_val(*v)).collect();
                let cal_s = match callee {
                    CallCallee::Direct(t) => t.symbol_name().to_string(),
                    CallCallee::Indirect(v) => format!("((fn_ptr_t){})", fmt_val(*v)),
                };
                if let Some(d) = dst {
                    out.push_str(&format!("    v{} = {}({});\n", d.0, cal_s, arg_s.join(", ")));
                } else {
                    out.push_str(&format!("    {}({});\n", cal_s, arg_s.join(", ")));
                }
            }
            IrInst::Jump { target_label } => {
                if Some(target_label.as_str()) != next_lbl {
                    out.push_str(&format!("    goto {};\n", target_label));
                }
            }
            IrInst::CondJump {
                cond,
                true_label,
                false_label,
            } => {
                if Some(false_label.as_str()) == next_lbl {
                    out.push_str(&format!(
                        "    if ({}) goto {};\n",
                        fmt_val(*cond),
                        true_label
                    ));
                } else if Some(true_label.as_str()) == next_lbl {
                    out.push_str(&format!(
                        "    if (!({})) goto {};\n",
                        fmt_val(*cond),
                        false_label
                    ));
                } else {
                    out.push_str(&format!(
                        "    if ({}) goto {}; else goto {};\n",
                        fmt_val(*cond),
                        true_label,
                        false_label
                    ));
                }
            }
            IrInst::Ret { val, .. } => {
                if let Some(v) = val {
                    out.push_str(&format!("    return {};\n", fmt_val(*v)));
                } else {
                    out.push_str("    return 0;\n");
                }
            }
        }
    }
}

pub fn emit_c_pseudocode_for_function(func: &IrFunction) -> String {
    let mut decls: BTreeMap<IrReg, IrWidth> = BTreeMap::new();
    for blk in &func.blocks {
        for inst in &blk.insts {
            match inst {
                IrInst::Assign { dst, width, .. }
                | IrInst::BinOp { dst, width, .. }
                | IrInst::Load { dst, width, .. }
                | IrInst::Select { dst, width, .. } => {
                    decls.entry(*dst).or_insert(*width);
                }
                IrInst::GlobalAddr { dst, .. } | IrInst::Alloca { dst, .. } => {
                    decls.entry(*dst).or_insert(IrWidth::Ptr);
                }
                IrInst::Cast { dst, to_width, .. } => {
                    decls.entry(*dst).or_insert(*to_width);
                }
                IrInst::Cmp { dst, .. } => {
                    decls.entry(*dst).or_insert(IrWidth::I32);
                }
                IrInst::CallNative {
                    dst: Some(d),
                    ret_width,
                    ..
                } => {
                    decls.entry(*d).or_insert(*ret_width);
                }
                _ => {}
            }
        }
    }

    let mut params = Vec::new();
    for a in 0..func.arg_count {
        params.push(format!("uint64_t v{}", a));
        decls.remove(&IrReg(a as u32));
    }
    let sig_params = if params.is_empty() {
        "void".to_string()
    } else {
        params.join(", ")
    };

    let mut out = String::with_capacity(8192);
    out.push_str(&format!(
        "/* De-virtualized Function: {} (origin_va = 0x{:x}) */\n\
         uint64_t {}({})\n{{\n",
        func.name, func.origin_va, func.name, sig_params
    ));
    out.push_str(&format!(
        "    uint8_t local_frame[0x{:x}] = {{0}};\n",
        func.frame_bytes.max(64)
    ));
    for (reg, w) in decls {
        let cty = if w == IrWidth::Void { "uint64_t" } else { w.c_type() };
        out.push_str(&format!("    {} v{} = 0;\n", cty, reg.0));
    }
    out.push('\n');

    let hints = compute_structure_hints(func);
    for (idx, blk) in func.blocks.iter().enumerate() {
        let next_lbl = func.blocks.get(idx + 1).map(|b| b.label.as_str());
        emit_c_block(&mut out, blk, next_lbl, &hints);
    }
    out.push_str("}\n\n");
    out
}

pub fn emit_c_pseudocode_module(module: &IrModule) -> String {
    let mut s = format!(
        "/* ============================================================================ *\n\
         * NEP De-virtualized C Pseudocode (NEP-IR v1.0)                                *\n\
         * Module: {:<68} *\n\
         * ============================================================================ */\n\n\
         #include <stdint.h>\n#include <stdbool.h>\n\n",
        module.module_name
    );
    for f in &module.functions {
        s.push_str(&emit_c_pseudocode_for_function(f));
    }
    s
}

pub fn emit_cff_recovery_pseudocode(so_name: &str, rep: &OllvmCffReport) -> String {
    let mut s = format!(
        "/* ============================================================================ *\n\
         * OLLVM Control-Flow Flattening (CFF) Recovered Transition Graph               *\n\
         * Binary: {:<68} *\n\
         * Total Flattened Transitions     : {:<42} *\n\
         * Switch State Table Entries      : {:<42} *\n\
         * Resolved Direct Block Targets   : {:<42} *\n\
         * ============================================================================ */\n\n",
        so_name,
        rep.transitions.len(),
        rep.state_table_entries,
        rep.resolved_edges_count
    );
    s.push_str("void recovered_ollvm_cfg_edges(void)\n{\n");
    for tr in rep.transitions.iter().take(600) {
        let t_str = tr
            .resolved_true_va
            .map(|v| format!("loc_{:x}", v))
            .unwrap_or_else(|| format!("state_0x{:08x}", tr.true_state));
        let f_str = tr
            .resolved_false_va
            .map(|v| format!("loc_{:x}", v))
            .unwrap_or_else(|| format!("state_0x{:08x}", tr.false_state));
        if tr.true_state == tr.false_state {
            s.push_str(&format!(
                "    /* @ 0x{:x} (disp=0x{:x}) */ goto {};\n",
                tr.csel_va, tr.dispatcher_va, t_str
            ));
        } else {
            s.push_str(&format!(
                "    /* @ 0x{:x} (disp=0x{:x}) */ if (cond_{}) goto {}; else goto {};\n",
                tr.csel_va, tr.dispatcher_va, tr.cond_name, t_str, f_str
            ));
        }
    }
    s.push_str("}\n");
    s
}
