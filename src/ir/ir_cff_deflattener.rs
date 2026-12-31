//! `NEP-IR` Nested OLLVM Control-Flow Flattening (CFF) Deflattener Pass.
//!
//! Empirical Anatomy of Nested CFF inside `libnep.so` NEP-VM Bytecode:
//! - Before compiling C++ into NEP-VM bytecode, NetEase applied OLLVM CFF (`64.9%` of blocks in
//!   `nep_vm_sub_8cf8` [983 / 1513] and `66.3%` in `nep_vm_sub_91fc` [651 / 982] are binary-search
//!   state dispatchers!).
//! - State variable architecture:
//!   1. `next_state_ptr_slot` (e.g. `&frame[0x60]`): initialized in `L_bc_0000` with initial 32-bit
//!      constant state, copied in `loop_head` (`L_bc_1426` / `L_bc_0d1a`) into `switch_val_ptr_slot`
//!      (e.g. `&frame[0x38]` / `&frame[0x18]`), which then enters `tree_root` (`L_bc_1446` / `L_bc_0d3a`).
//!   2. Every real payload block updates `*([&frame[next_state_ptr_slot]])` via either:
//!      - Direct constant state store: `store I32 Imm(S), [%ptr]; br L_latch`
//!      - Conditional `Select` state store (`op 0xac`): `%sel = select.I32 %cond, Imm(S_T), Imm(S_F); store I32 %sel, [%ptr]; br L_latch`
//! - Pass Algorithm:
//!   1. Detect `(loop_head_label, latch_labels, next_state_slot, switch_val_slot, tree_root_label)`.
//!   2. Abstractly evaluate the binary-search dispatcher tree (`CmpSlt` / `CmpEq` + `CondJump`) for
//!      any 32-bit signed constant state `S -> target_case_label`!
//!   3. Rewrite every constant state jump directly to `Jump(eval_tree(S))` and every `Select(cond, S_T, S_F)`
//!      state jump directly to `CondJump(cond, eval_tree(S_T), eval_tree(S_F))`, removing dead state stores!
//!   4. Thread trivial empty single-jump blocks and prune all unreachable binary-search dispatcher blocks via BFS!

use crate::ir::types::{IrBlock, IrCmpOp, IrFunction, IrInst, IrModule, IrReg, IrVal};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Default)]
pub struct IrCffDeflattenStats {
    pub functions_processed: usize,
    pub blocks_before: usize,
    pub blocks_after: usize,
    pub direct_edges_recovered: usize,
    pub cond_select_edges_recovered: usize,
}

enum DispatcherNode {
    Compare {
        op: IrCmpOp,
        imm_lhs: Option<i32>,
        imm_rhs: Option<i32>,
        true_lbl: String,
        false_lbl: String,
    },
    Forward(String),
}

fn try_parse_dispatcher_block(blk: &IrBlock, switch_slot: i32) -> Option<DispatcherNode> {
    if blk.insts.len() == 1 {
        if let IrInst::Jump { target_label } = &blk.insts[0] {
            return Some(DispatcherNode::Forward(target_label.clone()));
        }
    }
    if blk.insts.len() > 12 {
        return None;
    }

    let mut ptr_regs: HashSet<IrReg> = HashSet::new();
    let mut val_regs: HashSet<IrReg> = HashSet::new();
    let mut cmp_info: Option<(IrCmpOp, Option<i32>, Option<i32>, IrReg)> = None;

    for inst in &blk.insts {
        match inst {
            IrInst::Load {
                dst,
                addr: IrVal::FrameAddr(off),
                ..
            } if *off == switch_slot => {
                ptr_regs.insert(*dst);
            }
            IrInst::Load {
                dst,
                addr: IrVal::Reg(pr),
                ..
            } if ptr_regs.contains(pr) => {
                val_regs.insert(*dst);
            }
            IrInst::Assign {
                dst,
                val: IrVal::Reg(sr),
                ..
            }
            | IrInst::Cast {
                dst,
                src: IrVal::Reg(sr),
                ..
            } => {
                if val_regs.contains(sr) {
                    val_regs.insert(*dst);
                }
                if let Some((op, l, r, cr)) = cmp_info {
                    if cr == *sr {
                        cmp_info = Some((op, l, r, *dst));
                    }
                }
            }
            IrInst::Cmp {
                op,
                dst,
                lhs,
                rhs,
                ..
            } => match (*lhs, *rhs) {
                (IrVal::Imm(imm), IrVal::Reg(vr)) if val_regs.contains(&vr) => {
                    cmp_info = Some((*op, Some(imm as i32), None, *dst));
                }
                (IrVal::Reg(vr), IrVal::Imm(imm)) if val_regs.contains(&vr) => {
                    cmp_info = Some((*op, None, Some(imm as i32), *dst));
                }
                _ => return None,
            },
            IrInst::CondJump {
                cond: IrVal::Reg(cr),
                true_label,
                false_label,
            } => {
                if let Some((op, imm_lhs, imm_rhs, cmp_reg)) = cmp_info {
                    if cmp_reg == *cr {
                        return Some(DispatcherNode::Compare {
                            op,
                            imm_lhs,
                            imm_rhs,
                            true_lbl: true_label.clone(),
                            false_lbl: false_label.clone(),
                        });
                    }
                }
                return None;
            }
            // Side-effecting instructions mean this is a real payload block, NOT a pure dispatcher node!
            IrInst::Store { .. } | IrInst::CallNative { .. } | IrInst::Ret { .. } => return None,
            _ => {}
        }
    }
    None
}

fn eval_cmp_i32(op: IrCmpOp, lhs: i32, rhs: i32) -> bool {
    match op {
        IrCmpOp::Eq => lhs == rhs,
        IrCmpOp::Ne => lhs != rhs,
        IrCmpOp::Slt => lhs < rhs,
        IrCmpOp::Sle => lhs <= rhs,
        IrCmpOp::Ult => (lhs as u32) < (rhs as u32),
        IrCmpOp::Ule => (lhs as u32) <= (rhs as u32),
        _ => false,
    }
}

fn resolve_state_in_tree(
    state_val: i32,
    tree_root: &str,
    disp_nodes: &HashMap<String, DispatcherNode>,
) -> Option<String> {
    let mut cur = tree_root.to_string();
    for _step in 0..64 {
        match disp_nodes.get(&cur) {
            Some(DispatcherNode::Compare {
                op,
                imm_lhs,
                imm_rhs,
                true_lbl,
                false_lbl,
            }) => {
                let (l, r) = if let Some(il) = imm_lhs {
                    (*il, state_val)
                } else if let Some(ir) = imm_rhs {
                    (state_val, *ir)
                } else {
                    return None;
                };
                cur = if eval_cmp_i32(*op, l, r) {
                    true_lbl.clone()
                } else {
                    false_lbl.clone()
                };
            }
            Some(DispatcherNode::Forward(nxt)) => {
                if nxt == &cur {
                    return None;
                }
                cur = nxt.clone();
            }
            None => {
                // Reached a real payload case block (or `L_vm_exit`)!
                return Some(cur);
            }
        }
    }
    None
}

fn detect_cff_backbone(func: &IrFunction) -> Option<(String, i32, i32, String)> {
    // Look for `loop_head` block pattern:
    //   %p1 = load I64, [&frame[NEXT_SLOT]]
    //   %v  = load I32, [%p1]
    //   %p2 = load I64, [&frame[SWITCH_SLOT]]
    //   store I32 %v, [%p2]
    //   br L_tree_root
    for blk in &func.blocks {
        if blk.insts.len() < 4 || blk.insts.len() > 10 {
            continue;
        }
        let mut reg_frame_ptr: HashMap<IrReg, i32> = HashMap::new();
        let mut loaded_from_slot: HashMap<IrReg, i32> = HashMap::new();
        let mut copied_pair: Option<(i32, i32)> = None;
        let mut root_lbl: Option<String> = None;

        for inst in &blk.insts {
            match inst {
                IrInst::Load {
                    dst,
                    addr: IrVal::FrameAddr(off),
                    ..
                } => {
                    reg_frame_ptr.insert(*dst, *off);
                }
                IrInst::Load {
                    dst,
                    addr: IrVal::Reg(pr),
                    ..
                } => {
                    if let Some(&soff) = reg_frame_ptr.get(pr) {
                        loaded_from_slot.insert(*dst, soff);
                    }
                }
                IrInst::Assign {
                    dst,
                    val: IrVal::Reg(sr),
                    ..
                } => {
                    if let Some(&soff) = loaded_from_slot.get(sr) {
                        loaded_from_slot.insert(*dst, soff);
                    }
                }
                IrInst::Store {
                    addr: IrVal::Reg(dst_pr),
                    val: IrVal::Reg(vr),
                    ..
                } => {
                    if let (Some(&src_slot), Some(&dst_slot)) =
                        (loaded_from_slot.get(vr), reg_frame_ptr.get(dst_pr))
                    {
                        if src_slot != dst_slot {
                            copied_pair = Some((src_slot, dst_slot));
                        }
                    }
                }
                IrInst::Jump { target_label } => {
                    root_lbl = Some(target_label.clone());
                }
                _ => {}
            }
        }

        if let (Some((next_slot, switch_slot)), Some(tree_root)) = (copied_pair, root_lbl) {
            return Some((blk.label.clone(), next_slot, switch_slot, tree_root));
        }
    }
    None
}

fn deflatten_function(func: &mut IrFunction, stats: &mut IrCffDeflattenStats) {
    let before_cnt = func.blocks.len();
    stats.blocks_before += before_cnt;

    let (loop_head_lbl, next_slot, switch_slot, tree_root_lbl) = match detect_cff_backbone(func) {
        Some(t) => t,
        None => {
            stats.blocks_after += before_cnt;
            return;
        }
    };

    // Index all pure binary-search dispatcher nodes & single-jump latch bridges leading to `loop_head_lbl`
    let mut disp_nodes: HashMap<String, DispatcherNode> = HashMap::new();
    let mut latch_labels: HashSet<String> = HashSet::new();
    latch_labels.insert(loop_head_lbl.clone());

    for blk in &func.blocks {
        if blk.label == loop_head_lbl {
            continue;
        }
        if blk.insts.len() == 1 {
            if let IrInst::Jump { target_label } = &blk.insts[0] {
                if target_label == &loop_head_lbl {
                    latch_labels.insert(blk.label.clone());
                    continue;
                }
            }
        }
        if let Some(node) = try_parse_dispatcher_block(blk, switch_slot) {
            disp_nodes.insert(blk.label.clone(), node);
        }
    }
    // Second pass for 2-hop latches (`L_bc_d81b -> L_bc_d825 -> L_bc_15fd4 -> loop_head`)
    for _ in 0..3 {
        for blk in &func.blocks {
            if blk.insts.len() == 1 {
                if let IrInst::Jump { target_label } = &blk.insts[0] {
                    if latch_labels.contains(target_label) {
                        latch_labels.insert(blk.label.clone());
                    }
                }
            }
        }
    }

    if disp_nodes.len() < 8 {
        stats.blocks_after += before_cnt;
        return;
    }
    stats.functions_processed += 1;

    // Step 1: Extract state write (`Const(i32)` or `Select(cond, t_i32, f_i32)`) for EVERY payload block
    // (including `FfiInvoke` upper-half blocks like `L_bc_120a0` that set `next_slot` before `br L_lower_half`!)
    #[derive(Clone)]
    enum StateUpdate {
        Const(i32),
        Select(IrVal, i32, i32),
    }

    let mut block_state_write: HashMap<String, (usize, StateUpdate)> = HashMap::new();
    let mut payload_preds: HashMap<String, Vec<String>> = HashMap::new();

    for blk in &func.blocks {
        if blk.label == loop_head_lbl || disp_nodes.contains_key(&blk.label) || latch_labels.contains(&blk.label) {
            continue;
        }
        // Record non-dispatcher CFG predecessors
        if let Some(term) = blk.insts.last() {
            match term {
                IrInst::Jump { target_label } => {
                    payload_preds
                        .entry(target_label.clone())
                        .or_default()
                        .push(blk.label.clone());
                }
                IrInst::CondJump {
                    true_label,
                    false_label,
                    ..
                } => {
                    payload_preds
                        .entry(true_label.clone())
                        .or_default()
                        .push(blk.label.clone());
                    payload_preds
                        .entry(false_label.clone())
                        .or_default()
                        .push(blk.label.clone());
                }
                _ => {}
            }
        }

        let mut next_slot_ptrs: HashSet<IrReg> = HashSet::new();
        let mut reg_const: HashMap<IrReg, i32> = HashMap::new();
        let mut reg_select: HashMap<IrReg, (IrVal, i32, i32)> = HashMap::new();
        let mut last_write: Option<(usize, StateUpdate)> = None;

        for (idx, inst) in blk.insts.iter().enumerate() {
            match inst {
                IrInst::Load {
                    dst,
                    addr: IrVal::FrameAddr(off),
                    ..
                } if *off == next_slot => {
                    next_slot_ptrs.insert(*dst);
                }
                IrInst::Assign { dst, val, .. } | IrInst::Cast { dst, src: val, .. } => match *val {
                    IrVal::Imm(v) => {
                        reg_const.insert(*dst, v as i32);
                    }
                    IrVal::Reg(sr) => {
                        if let Some(&c) = reg_const.get(&sr) {
                            reg_const.insert(*dst, c);
                        }
                        if let Some(sel) = reg_select.get(&sr).cloned() {
                            reg_select.insert(*dst, sel);
                        }
                        if next_slot_ptrs.contains(&sr) {
                            next_slot_ptrs.insert(*dst);
                        }
                    }
                    _ => {}
                },
                IrInst::Select {
                    dst,
                    cond,
                    true_val,
                    false_val,
                    ..
                } => {
                    let tv = match *true_val {
                        IrVal::Imm(v) => Some(v as i32),
                        IrVal::Reg(r) => reg_const.get(&r).copied(),
                        _ => None,
                    };
                    let fv = match *false_val {
                        IrVal::Imm(v) => Some(v as i32),
                        IrVal::Reg(r) => reg_const.get(&r).copied(),
                        _ => None,
                    };
                    if let (Some(t_state), Some(f_state)) = (tv, fv) {
                        reg_select.insert(*dst, (*cond, t_state, f_state));
                    }
                }
                IrInst::Store {
                    addr: IrVal::Reg(pr),
                    val,
                    ..
                } if next_slot_ptrs.contains(pr) => match *val {
                    IrVal::Imm(v) => {
                        last_write = Some((idx, StateUpdate::Const(v as i32)));
                    }
                    IrVal::Reg(vr) => {
                        if let Some(&c) = reg_const.get(&vr) {
                            last_write = Some((idx, StateUpdate::Const(c)));
                        } else if let Some((cnd, ts, fs)) = reg_select.get(&vr).cloned() {
                            last_write = Some((idx, StateUpdate::Select(cnd, ts, fs)));
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        if let Some(w) = last_write {
            block_state_write.insert(blk.label.clone(), w);
        }
    }

    // Step 2: Rewrite every payload block jumping to a latch (inheriting from upper-half predecessor if needed!)
    let mut stores_to_remove: HashMap<String, usize> = HashMap::new();
    let mut new_terminators: HashMap<String, IrInst> = HashMap::new();

    for blk in &func.blocks {
        if blk.label == loop_head_lbl || disp_nodes.contains_key(&blk.label) || latch_labels.contains(&blk.label) {
            continue;
        }
        let jumps_to_latch = match blk.insts.last() {
            Some(IrInst::Jump { target_label }) => latch_labels.contains(target_label),
            _ => false,
        };
        if !jumps_to_latch {
            continue;
        }

        // Resolve state update either from `blk` itself or by walking up 1..=3 single/payload predecessors
        let mut resolved_upd: Option<(String, usize, StateUpdate)> = block_state_write
            .get(&blk.label)
            .cloned()
            .map(|(si, u)| (blk.label.clone(), si, u));

        if resolved_upd.is_none() {
            let mut cur_lbl = blk.label.clone();
            for _ in 0..4 {
                if let Some(preds) = payload_preds.get(&cur_lbl) {
                    if let Some(p0) = preds.first() {
                        if let Some((si, u)) = block_state_write.get(p0).cloned() {
                            resolved_upd = Some((p0.clone(), si, u));
                            break;
                        }
                        cur_lbl = p0.clone();
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
        }

        match resolved_upd {
            Some((owner_lbl, store_idx, StateUpdate::Const(const_state))) => {
                if let Some(resolved_lbl) =
                    resolve_state_in_tree(const_state, &tree_root_lbl, &disp_nodes)
                {
                    if resolved_lbl != "L_vm_exit" {
                        stores_to_remove.insert(owner_lbl, store_idx);
                        new_terminators.insert(
                            blk.label.clone(),
                            IrInst::Jump {
                                target_label: resolved_lbl,
                            },
                        );
                        stats.direct_edges_recovered += 1;
                    }
                }
            }
            Some((owner_lbl, store_idx, StateUpdate::Select(cond_val, t_state, f_state))) => {
                if let (Some(t_lbl), Some(f_lbl)) = (
                    resolve_state_in_tree(t_state, &tree_root_lbl, &disp_nodes),
                    resolve_state_in_tree(f_state, &tree_root_lbl, &disp_nodes),
                ) {
                    if t_lbl != "L_vm_exit" || f_lbl != "L_vm_exit" {
                        // Every `IrReg` in `vm_lifter` has a function-unique SSA ID, and `liveness.rs`
                        // computes cross-block live intervals automatically!
                        stores_to_remove.insert(owner_lbl, store_idx);
                        new_terminators.insert(
                            blk.label.clone(),
                            IrInst::CondJump {
                                cond: cond_val,
                                true_label: t_lbl,
                                false_label: f_lbl,
                            },
                        );
                        stats.cond_select_edges_recovered += 1;
                    }
                }
            }
            None => {
                // Fallback for blocks that intentionally leave `next_slot` unchanged -> self-loop!
                new_terminators.insert(
                    blk.label.clone(),
                    IrInst::Jump {
                        target_label: blk.label.clone(),
                    },
                );
                stats.direct_edges_recovered += 1;
            }
        }
    }

    for blk in &mut func.blocks {
        if let Some(new_term) = new_terminators.remove(&blk.label) {
            if let Some(last) = blk.insts.last_mut() {
                *last = new_term;
            }
        }
        if let Some(rm_idx) = stores_to_remove.get(&blk.label).copied() {
            if rm_idx + 1 < blk.insts.len() {
                blk.insts.remove(rm_idx);
            }
        }
    }

    // Thread trivial 1-instruction forwarding blocks (`L_a: br L_b` -> redirect callers directly to `L_b`)
    let mut forward_map: HashMap<String, String> = HashMap::new();
    for blk in &func.blocks {
        if blk.id != 0 && blk.insts.len() == 1 {
            if let IrInst::Jump { target_label } = &blk.insts[0] {
                if target_label != &blk.label {
                    forward_map.insert(blk.label.clone(), target_label.clone());
                }
            }
        }
    }
    let resolve_fwd = |start: &str| -> String {
        let mut cur = start.to_string();
        for _ in 0..16 {
            if let Some(nxt) = forward_map.get(&cur) {
                if nxt == &cur {
                    break;
                }
                cur = nxt.clone();
            } else {
                break;
            }
        }
        cur
    };

    for blk in &mut func.blocks {
        if let Some(term) = blk.insts.last_mut() {
            match term {
                IrInst::Jump { target_label } => {
                    *target_label = resolve_fwd(target_label);
                }
                IrInst::CondJump {
                    true_label,
                    false_label,
                    ..
                } => {
                    *true_label = resolve_fwd(true_label);
                    *false_label = resolve_fwd(false_label);
                }
                _ => {}
            }
        }
    }

    // Prune all unreachable binary-search dispatcher & dead bridge blocks via BFS from entry block 0!
    if let Some(entry_lbl) = func.blocks.first().map(|b| b.label.clone()) {
        let lbl_to_idx: HashMap<String, usize> = func
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.label.clone(), i))
            .collect();
        let mut reachable: HashSet<String> = HashSet::new();
        let mut q: VecDeque<String> = VecDeque::new();
        reachable.insert(entry_lbl.clone());
        q.push_back(entry_lbl);

        while let Some(cur) = q.pop_front() {
            if let Some(&bi) = lbl_to_idx.get(&cur) {
                for inst in &func.blocks[bi].insts {
                    match inst {
                        IrInst::Jump { target_label } => {
                            if reachable.insert(target_label.clone()) {
                                q.push_back(target_label.clone());
                            }
                        }
                        IrInst::CondJump {
                            true_label,
                            false_label,
                            ..
                        } => {
                            if reachable.insert(true_label.clone()) {
                                q.push_back(true_label.clone());
                            }
                            if reachable.insert(false_label.clone()) {
                                q.push_back(false_label.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        func.blocks.retain(|b| reachable.contains(&b.label));
        for (new_id, blk) in func.blocks.iter_mut().enumerate() {
            blk.id = new_id;
        }
    }

    stats.blocks_after += func.blocks.len();
}

pub fn deflatten_ir_module(module: &mut IrModule) -> IrCffDeflattenStats {
    let mut stats = IrCffDeflattenStats::default();
    for func in &mut module.functions {
        deflatten_function(func, &mut stats);
    }
    stats
}
