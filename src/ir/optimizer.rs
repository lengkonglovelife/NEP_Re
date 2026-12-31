//! `NEP-IR` Optimizer Passes:
//! 1. Intra-block Copy & Constant Propagation
//! 2. `GlobalAddr` -> `CallNative(Indirect -> Direct)` Devirtualized Symbol Folding
//! 3. Integer Constant Folding & Algebraic Identities
//! 4. Function-wide Dead Code Elimination (DCE) of unused pure virtual registers

use crate::ir::types::{
    CallCallee, ExternalSymTarget, IrBinOp, IrFunction, IrInst, IrModule, IrReg, IrVal,
};
use std::collections::{HashMap, HashSet};

fn eval_const_binop(op: IrBinOp, a: i64, b: i64) -> Option<i64> {
    Some(match op {
        IrBinOp::Add => a.wrapping_add(b),
        IrBinOp::Sub => a.wrapping_sub(b),
        IrBinOp::Mul => a.wrapping_mul(b),
        IrBinOp::SDiv => if b == 0 { return None } else { a.wrapping_div(b) },
        IrBinOp::UDiv => if b == 0 { return None } else { ((a as u64) / (b as u64)) as i64 },
        IrBinOp::SRem => if b == 0 { return None } else { a.wrapping_rem(b) },
        IrBinOp::URem => if b == 0 { return None } else { ((a as u64) % (b as u64)) as i64 },
        IrBinOp::And => a & b,
        IrBinOp::Or => a | b,
        IrBinOp::Xor => a ^ b,
        IrBinOp::Shl => a.wrapping_shl((b & 63) as u32),
        IrBinOp::Lsr => ((a as u64).wrapping_shr((b & 63) as u32)) as i64,
        IrBinOp::Asr => a.wrapping_shr((b & 63) as u32),
        _ => return None,
    })
}

fn subst_val(v: IrVal, env: &HashMap<IrReg, IrVal>) -> IrVal {
    match v {
        IrVal::Reg(r) => env.get(&r).copied().unwrap_or(v),
        _ => v,
    }
}

fn optimize_function(func: &mut IrFunction) {
    // Pass 1: Propagate copies, constants, and GlobalAddr symbol targets
    for blk in &mut func.blocks {
        let mut env: HashMap<IrReg, IrVal> = HashMap::new();
        let mut sym_env: HashMap<IrReg, ExternalSymTarget> = HashMap::new();

        for inst in &mut blk.insts {
            match inst {
                IrInst::Assign { dst, val, .. } => {
                    *val = subst_val(*val, &env);
                    if let IrVal::Reg(sr) = *val {
                        if let Some(st) = sym_env.get(&sr).cloned() {
                            sym_env.insert(*dst, st);
                        }
                    }
                    env.insert(*dst, *val);
                }
                IrInst::GlobalAddr { dst, target } => {
                    env.remove(dst);
                    sym_env.insert(*dst, target.clone());
                }
                IrInst::Alloca {
                    dst, frame_offset, ..
                } => {
                    // Fold `Alloca` directly into `FrameAddr(frame_offset)` for direct `[sp, #imm]` addressing!
                    env.insert(*dst, IrVal::FrameAddr(*frame_offset));
                    sym_env.remove(dst);
                }
                IrInst::BinOp {
                    op,
                    width,
                    dst,
                    lhs,
                    rhs,
                } => {
                    *lhs = subst_val(*lhs, &env);
                    *rhs = subst_val(*rhs, &env);
                    let folded = match (*lhs, *rhs) {
                        (IrVal::Imm(a), IrVal::Imm(b)) => {
                            eval_const_binop(*op, a, b).map(IrVal::Imm)
                        }
                        (x, IrVal::Imm(0))
                            if matches!(
                                op,
                                IrBinOp::Add
                                    | IrBinOp::Sub
                                    | IrBinOp::Or
                                    | IrBinOp::Xor
                                    | IrBinOp::Shl
                                    | IrBinOp::Lsr
                                    | IrBinOp::Asr
                            ) =>
                        {
                            Some(x)
                        }
                        (x, IrVal::Imm(1)) if *op == IrBinOp::Mul => Some(x),
                        _ => None,
                    };
                    sym_env.remove(dst);
                    if let Some(fval) = folded {
                        let d = *dst;
                        let w = *width;
                        *inst = IrInst::Assign {
                            dst: d,
                            width: w,
                            val: fval,
                        };
                        env.insert(d, fval);
                    } else {
                        env.remove(dst);
                    }
                }
                IrInst::Cast { dst, src, kind, .. } => {
                    *src = subst_val(*src, &env);
                    sym_env.remove(dst);
                    if let (IrVal::Imm(i), false) = (*src, matches!(kind, crate::ir::types::IrCastKind::IntToFloat | crate::ir::types::IrCastKind::FloatToInt)) {
                        env.insert(*dst, IrVal::Imm(i));
                    } else {
                        env.remove(dst);
                    }
                }
                IrInst::Load { dst, addr, .. } => {
                    *addr = subst_val(*addr, &env);
                    env.remove(dst);
                    sym_env.remove(dst);
                }
                IrInst::Store { addr, val, .. } => {
                    *addr = subst_val(*addr, &env);
                    *val = subst_val(*val, &env);
                }
                IrInst::Cmp { dst, lhs, rhs, .. } => {
                    *lhs = subst_val(*lhs, &env);
                    *rhs = subst_val(*rhs, &env);
                    env.remove(dst);
                    sym_env.remove(dst);
                }
                IrInst::Select {
                    dst,
                    width,
                    cond,
                    true_val,
                    false_val,
                } => {
                    *cond = subst_val(*cond, &env);
                    *true_val = subst_val(*true_val, &env);
                    *false_val = subst_val(*false_val, &env);
                    sym_env.remove(dst);
                    if let IrVal::Imm(c) = *cond {
                        let chosen = if (c & 1) != 0 { *true_val } else { *false_val };
                        let d = *dst;
                        let w = *width;
                        *inst = IrInst::Assign {
                            dst: d,
                            width: w,
                            val: chosen,
                        };
                        env.insert(d, chosen);
                    } else {
                        env.remove(dst);
                    }
                }
                IrInst::CallNative {
                    dst, callee, args, ..
                } => {
                    for (a, _) in args {
                        *a = subst_val(*a, &env);
                    }
                    if let CallCallee::Indirect(v) = callee {
                        *v = subst_val(*v, &env);
                        if let IrVal::Reg(r) = *v {
                            if let Some(st) = sym_env.get(&r).cloned() {
                                *callee = CallCallee::Direct(st);
                            }
                        }
                    }
                    if let Some(d) = dst {
                        env.remove(d);
                        sym_env.remove(d);
                    }
                }
                IrInst::CondJump { cond, .. } => {
                    *cond = subst_val(*cond, &env);
                }
                IrInst::Ret { val, .. } => {
                    if let Some(v) = val {
                        *v = subst_val(*v, &env);
                    }
                }
                IrInst::Jump { .. } => {}
            }
        }
    }

    // Pass 2: Iterative Dead Code Elimination (3 rounds)
    for _ in 0..3 {
        let mut used: HashSet<IrReg> = HashSet::new();
        let mark_val = |v: &IrVal, set: &mut HashSet<IrReg>| {
            if let IrVal::Reg(r) = v {
                set.insert(*r);
            }
        };

        for blk in &func.blocks {
            for inst in &blk.insts {
                match inst {
                    IrInst::Assign { val, .. } => mark_val(val, &mut used),
                    IrInst::GlobalAddr { .. } | IrInst::Alloca { .. } | IrInst::Jump { .. } => {}
                    IrInst::BinOp { lhs, rhs, .. } | IrInst::Cmp { lhs, rhs, .. } => {
                        mark_val(lhs, &mut used);
                        mark_val(rhs, &mut used);
                    }
                    IrInst::Select {
                        cond,
                        true_val,
                        false_val,
                        ..
                    } => {
                        mark_val(cond, &mut used);
                        mark_val(true_val, &mut used);
                        mark_val(false_val, &mut used);
                    }
                    IrInst::Cast { src, .. } => mark_val(src, &mut used),
                    IrInst::Load { addr, .. } => mark_val(addr, &mut used),
                    IrInst::Store { addr, val, .. } => {
                        mark_val(addr, &mut used);
                        mark_val(val, &mut used);
                    }
                    IrInst::CallNative { callee, args, .. } => {
                        if let CallCallee::Indirect(v) = callee {
                            mark_val(v, &mut used);
                        }
                        for (a, _) in args {
                            mark_val(a, &mut used);
                        }
                    }
                    IrInst::CondJump { cond, .. } => mark_val(cond, &mut used),
                    IrInst::Ret { val, .. } => {
                        if let Some(v) = val {
                            mark_val(v, &mut used);
                        }
                    }
                }
            }
        }

        for blk in &mut func.blocks {
            blk.insts.retain(|inst| match inst {
                IrInst::Assign { dst, .. }
                | IrInst::GlobalAddr { dst, .. }
                | IrInst::Alloca { dst, .. }
                | IrInst::BinOp { dst, .. }
                | IrInst::Cast { dst, .. }
                | IrInst::Load { dst, .. }
                | IrInst::Cmp { dst, .. }
                | IrInst::Select { dst, .. } => used.contains(dst),
                // Always retain side-effecting stores, native calls, and branches!
                IrInst::Store { .. }
                | IrInst::CallNative { .. }
                | IrInst::Jump { .. }
                | IrInst::CondJump { .. }
                | IrInst::Ret { .. } => true,
            });
        }
    }
}

pub fn optimize_ir_module(module: &mut IrModule) {
    for func in &mut module.functions {
        optimize_function(func);
    }
}
