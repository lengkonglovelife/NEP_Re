//! `NEP-IR` Stack-Slot Peephole & Redundant Store-Load Forwarding Pass.
//! Forwards intra-block `[FrameAddr(off)]` stores directly into immediately following loads
//! from the same `FrameAddr(off)`, and eliminates no-op self-assignments (`%rK = %rK`),
//! dramatically reducing stack traffic before AArch64 register allocation!

use crate::ir::types::{IrFunction, IrInst, IrModule, IrVal};
use std::collections::{HashMap, HashSet};

fn mark_escaped_or_loaded_val(v: IrVal, live_slots: &mut HashSet<i32>) {
    if let IrVal::FrameAddr(off) = v {
        live_slots.insert(off);
    }
}

fn peephole_function(func: &mut IrFunction) {
    // Pass 1: Intra-block `[FrameAddr(off)]` Store-to-Load Forwarding
    for blk in &mut func.blocks {
        let mut frame_cache: HashMap<i32, IrVal> = HashMap::new();

        for inst in &mut blk.insts {
            match inst {
                IrInst::Store { addr, val, .. } => {
                    if let IrVal::FrameAddr(off) = *addr {
                        frame_cache.insert(off, *val);
                    } else {
                        // Pointer store through unknown address may alias frame slots -> invalidate conservatively
                        frame_cache.clear();
                    }
                }
                IrInst::Load { dst, width, addr } => {
                    if let IrVal::FrameAddr(off) = *addr {
                        if let Some(&cached_val) = frame_cache.get(&off) {
                            let d = *dst;
                            let w = *width;
                            *inst = IrInst::Assign {
                                dst: d,
                                width: w,
                                val: cached_val,
                            };
                        }
                    }
                }
                IrInst::CallNative { .. } => {
                    // External call may mutate frame pointers passed by reference
                    frame_cache.clear();
                }
                _ => {}
            }
        }
    }

    // Pass 2: Function-wide Dead Frame-Slot Store Elimination
    // Any `FrameAddr(off)` that is never loaded from AND never has its address taken/escaped
    // as a value in `Assign`, `Store(val)`, `BinOp`, `Cmp`, `Cast`, `CallNative`, or `Ret` is dead!
    let mut live_frame_slots: HashSet<i32> = HashSet::new();
    for blk in &func.blocks {
        for inst in &blk.insts {
            match inst {
                IrInst::Load { addr, .. } => mark_escaped_or_loaded_val(*addr, &mut live_frame_slots),
                IrInst::Store { val, .. } => {
                    // Note: `addr` being `FrameAddr(off)` is the store target itself, NOT an address escape;
                    // `val` being `FrameAddr(off)` means the slot's address is stored into a pointer (escape!).
                    mark_escaped_or_loaded_val(*val, &mut live_frame_slots);
                }
                IrInst::Assign { val, .. } => mark_escaped_or_loaded_val(*val, &mut live_frame_slots),
                IrInst::BinOp { lhs, rhs, .. } | IrInst::Cmp { lhs, rhs, .. } => {
                    mark_escaped_or_loaded_val(*lhs, &mut live_frame_slots);
                    mark_escaped_or_loaded_val(*rhs, &mut live_frame_slots);
                }
                IrInst::Select {
                    cond,
                    true_val,
                    false_val,
                    ..
                } => {
                    mark_escaped_or_loaded_val(*cond, &mut live_frame_slots);
                    mark_escaped_or_loaded_val(*true_val, &mut live_frame_slots);
                    mark_escaped_or_loaded_val(*false_val, &mut live_frame_slots);
                }
                IrInst::Cast { src, .. } => mark_escaped_or_loaded_val(*src, &mut live_frame_slots),
                IrInst::CallNative { callee, args, .. } => {
                    if let crate::ir::types::CallCallee::Indirect(cv) = callee {
                        mark_escaped_or_loaded_val(*cv, &mut live_frame_slots);
                    }
                    for &(av, _) in args {
                        mark_escaped_or_loaded_val(av, &mut live_frame_slots);
                    }
                }
                IrInst::CondJump { cond, .. } => {
                    mark_escaped_or_loaded_val(*cond, &mut live_frame_slots);
                }
                IrInst::Ret { val: Some(rv), .. } => {
                    mark_escaped_or_loaded_val(*rv, &mut live_frame_slots);
                }
                _ => {}
            }
        }
    }

    for blk in &mut func.blocks {
        blk.insts.retain(|inst| match inst {
            IrInst::Store {
                addr: IrVal::FrameAddr(off),
                ..
            } => live_frame_slots.contains(off),
            IrInst::Assign {
                dst,
                val: IrVal::Reg(sr),
                ..
            } => dst != sr,
            _ => true,
        });
    }
}

pub fn run_peephole_module(module: &mut IrModule) {
    for func in &mut module.functions {
        peephole_function(func);
    }
}
