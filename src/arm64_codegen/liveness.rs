//! Virtual Register Live-Interval Analyzer for Linear-Scan AArch64 Register Allocation.
//! Computes `[start_point, end_point]` liveness ranges across linearized basic blocks and
//! tracks whether each interval crosses any `IrInst::CallNative` site so short-lived temporaries
//! can safely use caller-saved `x9..x15` without spilling or callee-saved frame overhead!

use crate::ir::types::{CallCallee, IrFunction, IrInst, IrReg, IrVal};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct LiveInterval {
    pub reg: IrReg,
    pub start: usize,
    pub end: usize,
    pub crosses_call: bool,
    pub is_incoming_arg: Option<u8>,
}

pub fn compute_live_intervals(func: &IrFunction) -> Vec<LiveInterval> {
    let mut ranges: BTreeMap<IrReg, (usize, usize)> = BTreeMap::new();
    let mut call_positions: Vec<usize> = Vec::new();

    // Incoming arguments `IrReg(0..arg_count)` are live from point 0
    for a in 0..func.arg_count.min(8) {
        ranges.insert(IrReg(a as u32), (0, 0));
    }

    let touch = |r: IrReg, pos: usize, map: &mut BTreeMap<IrReg, (usize, usize)>| {
        map.entry(r)
            .and_modify(|(s, e)| {
                if pos < *s {
                    *s = pos;
                }
                if pos > *e {
                    *e = pos;
                }
            })
            .or_insert((pos, pos));
    };

    let touch_val = |v: &IrVal, pos: usize, map: &mut BTreeMap<IrReg, (usize, usize)>| {
        if let IrVal::Reg(r) = v {
            touch(*r, pos, map);
        }
    };

    let mut pos = 1usize;
    for blk in &func.blocks {
        for inst in &blk.insts {
            match inst {
                IrInst::Assign { dst, val, .. } => {
                    touch_val(val, pos, &mut ranges);
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::GlobalAddr { dst, .. } | IrInst::Alloca { dst, .. } => {
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::BinOp { dst, lhs, rhs, .. } | IrInst::Cmp { dst, lhs, rhs, .. } => {
                    touch_val(lhs, pos, &mut ranges);
                    touch_val(rhs, pos, &mut ranges);
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::Select {
                    dst,
                    cond,
                    true_val,
                    false_val,
                    ..
                } => {
                    touch_val(cond, pos, &mut ranges);
                    touch_val(true_val, pos, &mut ranges);
                    touch_val(false_val, pos, &mut ranges);
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::Cast { dst, src, .. } => {
                    touch_val(src, pos, &mut ranges);
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::Load { dst, addr, .. } => {
                    touch_val(addr, pos, &mut ranges);
                    touch(*dst, pos, &mut ranges);
                }
                IrInst::Store { addr, val, .. } => {
                    touch_val(addr, pos, &mut ranges);
                    touch_val(val, pos, &mut ranges);
                }
                IrInst::CallNative {
                    dst, callee, args, ..
                } => {
                    if let CallCallee::Indirect(v) = callee {
                        touch_val(v, pos, &mut ranges);
                    }
                    for (a, _) in args {
                        touch_val(a, pos, &mut ranges);
                    }
                    call_positions.push(pos);
                    if let Some(d) = dst {
                        touch(*d, pos, &mut ranges);
                    }
                }
                IrInst::CondJump { cond, .. } => {
                    touch_val(cond, pos, &mut ranges);
                }
                IrInst::Ret { val, .. } => {
                    if let Some(v) = val {
                        touch_val(v, pos, &mut ranges);
                    }
                }
                IrInst::Jump { .. } => {}
            }
            pos += 1;
        }
    }

    let mut intervals: Vec<LiveInterval> = ranges
        .into_iter()
        .map(|(reg, (start, end))| {
            // Interval crosses a call if any `call_pos` satisfies `start < call_pos && call_pos < end`
            let crosses_call = call_positions
                .iter()
                .any(|&cp| start < cp && cp < end);
            let is_incoming_arg = if (reg.0 as usize) < func.arg_count.min(8) {
                Some(reg.0 as u8)
            } else {
                None
            };
            LiveInterval {
                reg,
                start,
                end,
                crosses_call,
                is_incoming_arg,
            }
        })
        .collect();

    intervals.sort_by_key(|iv| (iv.start, iv.reg.0));
    intervals
}
