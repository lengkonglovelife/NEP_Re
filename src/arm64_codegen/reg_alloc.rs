//! Poletto & Sarkar Linear-Scan AAPCS64 Register Allocator with Live-Interval Expiry.
//! Recycles caller-saved (`x9..x15`) and callee-saved (`x19..x28`) physical registers as soon
//! as a virtual register's `LiveInterval` expires, minimizing stack spills and frame size!

use crate::arm64_codegen::liveness::compute_live_intervals;
use crate::ir::types::{IrFunction, IrReg};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysLoc {
    Reg(u8),
    SpillSlot(u32),
}

#[derive(Debug, Clone)]
pub struct FunctionRegPlan {
    pub loc_map: HashMap<IrReg, PhysLoc>,
    pub used_callee_saved: Vec<u8>,
    pub save_area_bytes: u32,
    pub local_frame_base: u32,
    pub total_stack_bytes: u32,
}

pub fn reg_name_64(r: u8) -> &'static str {
    const NAMES: [&str; 31] = [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30",
    ];
    NAMES.get(r as usize).copied().unwrap_or("x16")
}

pub fn reg_name_32(r: u8) -> &'static str {
    const NAMES: [&str; 31] = [
        "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13",
        "w14", "w15", "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26",
        "w27", "w28", "w29", "w30",
    ];
    NAMES.get(r as usize).copied().unwrap_or("w16")
}

pub fn allocate_registers(func: &IrFunction) -> FunctionRegPlan {
    let intervals = compute_live_intervals(func);

    let mut free_caller: Vec<u8> = vec![15, 14, 13, 12, 11, 10, 9];
    let mut free_callee: Vec<u8> = vec![28, 27, 26, 25, 24, 23, 22, 21, 20, 19];
    let mut free_spills: Vec<u32> = Vec::new();
    let mut max_spill_slots = 0u32;

    // Active list: `(end_pos, IrReg, PhysLoc, is_callee_saved_pool)`
    let mut active: Vec<(usize, IrReg, PhysLoc, bool)> = Vec::new();
    let mut loc_map: HashMap<IrReg, PhysLoc> = HashMap::new();
    let mut used_cs_set: BTreeSet<u8> = BTreeSet::new();

    for iv in &intervals {
        // 1. Expire finished intervals (`act.end < iv.start`) and recycle their physical registers / spill slots!
        let mut still_active = Vec::with_capacity(active.len());
        for (end_p, r_id, loc, is_cs) in active.drain(..) {
            if end_p < iv.start {
                match loc {
                    PhysLoc::Reg(pr) => {
                        if is_cs {
                            free_callee.push(pr);
                        } else if (9..=15).contains(&pr) {
                            free_caller.push(pr);
                        }
                    }
                    PhysLoc::SpillSlot(slot_idx) => {
                        free_spills.push(slot_idx);
                    }
                }
            } else {
                still_active.push((end_p, r_id, loc, is_cs));
            }
        }
        active = still_active;

        // 2. Allocate physical register (preferring caller-saved `x9..x15` when `!iv.crosses_call`!)
        let chosen: (PhysLoc, bool) = if let Some(arg_i) = iv.is_incoming_arg {
            if !iv.crosses_call {
                (PhysLoc::Reg(arg_i), false)
            } else if let Some(pr) = free_callee.pop() {
                used_cs_set.insert(pr);
                (PhysLoc::Reg(pr), true)
            } else {
                let sidx = free_spills.pop().unwrap_or_else(|| {
                    let s = max_spill_slots;
                    max_spill_slots += 1;
                    s
                });
                (PhysLoc::SpillSlot(sidx), false)
            }
        } else if !iv.crosses_call {
            if let Some(pr) = free_caller.pop() {
                (PhysLoc::Reg(pr), false)
            } else if let Some(pr) = free_callee.pop() {
                used_cs_set.insert(pr);
                (PhysLoc::Reg(pr), true)
            } else {
                let sidx = free_spills.pop().unwrap_or_else(|| {
                    let s = max_spill_slots;
                    max_spill_slots += 1;
                    s
                });
                (PhysLoc::SpillSlot(sidx), false)
            }
        } else if let Some(pr) = free_callee.pop() {
            used_cs_set.insert(pr);
            (PhysLoc::Reg(pr), true)
        } else {
            let sidx = free_spills.pop().unwrap_or_else(|| {
                let s = max_spill_slots;
                max_spill_slots += 1;
                s
            });
            (PhysLoc::SpillSlot(sidx), false)
        };

        loc_map.insert(iv.reg, chosen.0);
        active.push((iv.end, iv.reg, chosen.0, chosen.1));
    }

    let used_callee_saved: Vec<u8> = used_cs_set.into_iter().collect();
    let cs_pairs = (used_callee_saved.len() + 1) / 2;
    let save_area_bytes = 16 + (cs_pairs as u32) * 16; // `[sp, #0]` = (x29, x30), `[sp, #16..]` = callee-saved pairs
    let local_frame_base = (save_area_bytes + 15) & !15;
    let spill_base = local_frame_base + ((func.frame_bytes + 15) & !15);

    // Convert logical spill slot index `0..max_spill_slots` into actual byte offset from SP
    for loc in loc_map.values_mut() {
        if let PhysLoc::SpillSlot(sidx) = loc {
            *loc = PhysLoc::SpillSlot(spill_base + (*sidx) * 8);
        }
    }

    let raw_total = spill_base + max_spill_slots * 8;
    let total_stack_bytes = ((raw_total + 15) & !15).max(32);

    FunctionRegPlan {
        loc_map,
        used_callee_saved,
        save_area_bytes,
        local_frame_base,
        total_stack_bytes,
    }
}
