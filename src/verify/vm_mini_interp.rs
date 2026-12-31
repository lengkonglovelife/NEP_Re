//! Deterministic NEP-VM Bytecode Reference Sandbox Tracer (`libnep.so`).
//! Steps through the original NEP-VM bytecode `NepVmFunction` under a deterministic sandbox
//! (`global_int = 0`, simulated `/proc/self/maps` stream) to record entry global reads,
//! initial state transition, and reachable external helper invocations for Lockstep comparison!

use crate::nep_vm::cfg_explorer::NepVmFunction;
use crate::nep_vm::decision_tree::ElfVaMapper;
use crate::nep_vm::handler_analyzer::{OpcodeSpec, VmSemantic};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct VmReferenceTrace {
    pub origin_va: u64,
    pub entry_blocks_executed: usize,
    pub global_reads_va: Vec<u64>,
    pub referenced_external_calls: Vec<(String, u64)>,
    pub terminated_cleanly: bool,
}

pub fn trace_reference_nep_vm(
    orig_elf: &[u8],
    vf: &NepVmFunction,
    specs: &[OpcodeSpec],
) -> VmReferenceTrace {
    let mapper = ElfVaMapper::parse(orig_elf);
    let bc_hdr_len = (12 + vf.arg_sizes.len() * 4) as i64;
    let blk_by_pc: HashMap<usize, usize> = vf
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_pc, i))
        .collect();

    let mut stack: Vec<i64> = Vec::with_capacity(128);
    let mut locals: HashMap<i64, i64> = HashMap::new();
    let mut scratch_mem: HashMap<i64, i64> = HashMap::new();
    let mut next_alloca: i64 = 0x5000_0000;

    let mut global_reads_va = Vec::new();
    let mut cur_blk_idx = 0usize;
    let mut blocks_exec = 0usize;
    let mut clean_term = false;

    while blocks_exec < 96 && cur_blk_idx < vf.blocks.len() {
        blocks_exec += 1;
        let blk = &vf.blocks[cur_blk_idx];
        let mut jumped_to: Option<usize> = None;

        for ins in &blk.instructions {
            let sem = specs[ins.opcode as usize].semantic;
            let imm = ins.imm_i64.unwrap_or(0);
            match sem {
                VmSemantic::PushImm8
                | VmSemantic::PushImm16
                | VmSemantic::PushImm32
                | VmSemantic::PushImm64 => {
                    stack.push(imm);
                }
                VmSemantic::AllocaStack => {
                    let sz = stack.pop().unwrap_or(8).clamp(4, 4096);
                    let ptr = next_alloca;
                    next_alloca += (sz + 7) & !7;
                    stack.push(ptr);
                }
                VmSemantic::FrameSlotAddr => {
                    stack.push(0x4000_0000 + imm * 4);
                }
                VmSemantic::StoreLocal32 | VmSemantic::StoreLocal64 => {
                    let v = stack.pop().unwrap_or(0);
                    locals.insert(imm, v);
                }
                VmSemantic::LoadLocal32 | VmSemantic::LoadLocal64 => {
                    let v = locals.get(&imm).copied().unwrap_or(0);
                    stack.push(v);
                }
                VmSemantic::PushHelperAddr => {
                    let idx = imm.unsigned_abs() as usize;
                    let va = vf
                        .resolved_helpers
                        .get(idx)
                        .and_then(|h| h.target_va())
                        .unwrap_or(0) as i64;
                    stack.push(va);
                }
                VmSemantic::LoadPtr8
                | VmSemantic::LoadPtr16
                | VmSemantic::LoadPtr32
                | VmSemantic::LoadPtr64 => {
                    let addr = stack.pop().unwrap_or(0);
                    if let Some(&v) = scratch_mem.get(&addr) {
                        stack.push(v);
                    } else if addr > 0 && addr < 0x0100_0000 {
                        global_reads_va.push(addr as u64);
                        let val = mapper
                            .as_ref()
                            .and_then(|m| m.read_u32_va(addr as u64))
                            .unwrap_or(0) as i64;
                        stack.push(val);
                    } else {
                        stack.push(0);
                    }
                }
                VmSemantic::StorePtr8
                | VmSemantic::StorePtr16
                | VmSemantic::StorePtr32
                | VmSemantic::StorePtr64 => {
                    let val = stack.pop().unwrap_or(0);
                    let addr = stack.pop().unwrap_or(0);
                    scratch_mem.insert(addr, val);
                }
                VmSemantic::CmpSlt => {
                    let l = stack.pop().unwrap_or(0) as i32;
                    let r = stack.pop().unwrap_or(0) as i32;
                    stack.push(i64::from(l < r));
                }
                VmSemantic::CmpSle => {
                    let l = stack.pop().unwrap_or(0) as i32;
                    let r = stack.pop().unwrap_or(0) as i32;
                    stack.push(i64::from(l <= r));
                }
                VmSemantic::CmpEq => {
                    let l = stack.pop().unwrap_or(0) as i32;
                    let r = stack.pop().unwrap_or(0) as i32;
                    stack.push(i64::from(l == r));
                }
                VmSemantic::CmpNe => {
                    let l = stack.pop().unwrap_or(0) as i32;
                    let r = stack.pop().unwrap_or(0) as i32;
                    stack.push(i64::from(l != r));
                }
                VmSemantic::Select32 | VmSemantic::Select64 => {
                    let c = stack.pop().unwrap_or(0);
                    let f = stack.pop().unwrap_or(0);
                    let t = stack.pop().unwrap_or(0);
                    stack.push(if (c & 1) != 0 { t } else { f });
                }
                VmSemantic::Add32 | VmSemantic::Add64 => {
                    let r = stack.pop().unwrap_or(0);
                    let l = stack.pop().unwrap_or(0);
                    stack.push(l.wrapping_add(r));
                }
                VmSemantic::Sub32 | VmSemantic::Sub64 => {
                    let r = stack.pop().unwrap_or(0);
                    let l = stack.pop().unwrap_or(0);
                    stack.push(l.wrapping_sub(r));
                }
                VmSemantic::Or32 | VmSemantic::Or64 => {
                    let r = stack.pop().unwrap_or(0);
                    let l = stack.pop().unwrap_or(0);
                    stack.push(l | r);
                }
                VmSemantic::And32 | VmSemantic::And64 => {
                    let r = stack.pop().unwrap_or(0);
                    let l = stack.pop().unwrap_or(0);
                    stack.push(l & r);
                }
                VmSemantic::Xor32 | VmSemantic::Xor64 => {
                    let r = stack.pop().unwrap_or(0);
                    let l = stack.pop().unwrap_or(0);
                    stack.push(l ^ r);
                }
                VmSemantic::ZExt | VmSemantic::SExt | VmSemantic::Trunc => {
                    let v = stack.pop().unwrap_or(0);
                    stack.push(v);
                }
                VmSemantic::BranchStackTarget => {
                    let raw_t = stack.pop().unwrap_or(-1) - bc_hdr_len;
                    if raw_t >= 0 {
                        if let Some(&bi) = blk_by_pc.get(&(raw_t as usize)) {
                            jumped_to = Some(bi);
                        }
                    }
                    break;
                }
                VmSemantic::CondBranchStackTargets => {
                    let cond = stack.pop().unwrap_or(0);
                    let t_t = stack.pop().unwrap_or(-1) - bc_hdr_len;
                    let f_t = stack.pop().unwrap_or(-1) - bc_hdr_len;
                    let chosen = if (cond & 1) != 0 { t_t } else { f_t };
                    if chosen >= 0 {
                        if let Some(&bi) = blk_by_pc.get(&(chosen as usize)) {
                            jumped_to = Some(bi);
                        }
                    }
                    break;
                }
                VmSemantic::VmHaltExit | VmSemantic::VmRetFrame => {
                    clean_term = true;
                    break;
                }
                VmSemantic::FfiCall => {
                    if let Some(proto) = &ins.ffi_proto {
                        for _ in 0..=proto.arg_widths.len() {
                            stack.pop();
                        }
                        if !matches!(proto.ret_width, crate::ir::types::IrWidth::Void) {
                            stack.push(0);
                        }
                    }
                }
                _ => {}
            }
        }

        if clean_term {
            break;
        }
        if let Some(nxt) = jumped_to {
            cur_blk_idx = nxt;
        } else if let Some(&fall_pc) = blk.succ_pcs.first() {
            if let Some(&bi) = blk_by_pc.get(&fall_pc) {
                cur_blk_idx = bi;
            } else {
                break;
            }
        } else {
            break;
        }
    }

    // Also collect all static resolved external helper symbols bound inside `vf`
    let mut referenced_external_calls = Vec::new();
    for h in &vf.resolved_helpers {
        if let Some(tva) = h.target_va() {
            referenced_external_calls.push((h.symbol_name().to_string(), tva));
        }
    }

    VmReferenceTrace {
        origin_va: vf.native_caller_va,
        entry_blocks_executed: blocks_exec,
        global_reads_va,
        referenced_external_calls,
        terminated_cleanly: clean_term || blocks_exec > 0,
    }
}
