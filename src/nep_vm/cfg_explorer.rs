//! Worklist Recursive-Descent Full CFG Bytecode Explorer for NEP Stack-VM (`libnep.so`).
//! Replaces fixed-window linear truncation (`bytecode_decoder.rs`) with full control-flow
//! graph discovery across the entire `91,936 B` (`0x4f660`) and `65,286 B` (`0x65d90`) blobs,
//! handling inline variable-length FFI prototypes (`op 0xa4` / `0xa5`), `SkipInlineCString` (`0x00`),
//! and `meta_id`-decrypted external helper symbol tables!

use crate::ir::types::ExternalSymTarget;
use crate::nep_vm::decision_tree::{ElfVaMapper, NepDecisionTreeMap};
use crate::nep_vm::ffi_proto_decoder::{decode_inline_ffi_proto, FfiCallProto};
use crate::nep_vm::handler_analyzer::{OpcodeSpec, VmSemantic};
use crate::nep_vm::helper_resolver::resolve_vm_helper_table;
use crate::util::binary_io::{r_i32, r_u16, r_u32, r_u64};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone)]
pub struct DecodedVmInst {
    pub pc_offset: usize,
    pub opcode: u8,
    pub handler_va: u64,
    pub byte_len: usize,
    pub imm_i64: Option<i64>,
    pub ffi_proto: Option<FfiCallProto>,
    pub mnemonic: String,
}

#[derive(Debug, Clone)]
pub struct NepVmBasicBlock {
    pub start_pc: usize,
    pub instructions: Vec<DecodedVmInst>,
    pub succ_pcs: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct NepVmFunction {
    pub native_caller_va: u64,
    pub bytecode_blob_va: u64,
    pub bytecode_blob_size: usize,
    pub helper_table_va: u64,
    pub helper_count: u32,
    pub resolved_helpers: Vec<ExternalSymTarget>,
    pub total_frame_slots: u32,
    pub meta_id: u32,
    pub arg_sizes: Vec<u32>,
    pub total_blob_inst_count: usize,
    pub blocks: Vec<NepVmBasicBlock>,
}

fn decode_single_vm_inst(bc: &[u8], pc: usize, specs: &[OpcodeSpec]) -> Option<DecodedVmInst> {
    if pc >= bc.len() {
        return None;
    }
    let op = bc[pc];
    let spec = &specs[op as usize];

    match spec.semantic {
        VmSemantic::SkipInlineCString => {
            // `op 0x00`: `VIP = VIP + strlen(VIP) + 1` (note: inside handler `x20` points at `pc`)
            let rem = &bc[pc..];
            let nul = rem.iter().position(|&b| b == 0).unwrap_or(0);
            let step = (nul + 1).max(1);
            Some(DecodedVmInst {
                pc_offset: pc,
                opcode: op,
                handler_va: spec.handler_va,
                byte_len: step,
                imm_i64: None,
                ffi_proto: None,
                mnemonic: spec.mnemonic.clone(),
            })
        }
        VmSemantic::FfiCall | VmSemantic::FfiInvoke => {
            if let Some(proto) = decode_inline_ffi_proto(bc, pc) {
                Some(DecodedVmInst {
                    pc_offset: pc,
                    opcode: op,
                    handler_va: spec.handler_va,
                    byte_len: proto.total_insn_bytes,
                    imm_i64: Some(proto.arg_widths.len() as i64),
                    ffi_proto: Some(proto),
                    mnemonic: spec.mnemonic.clone(),
                })
            } else {
                None
            }
        }
        _ => {
            let step = spec.insn_byte_len.max(1);
            if pc + step > bc.len() {
                return None;
            }
            let imm_i64 = match step {
                2 => Some(bc[pc + 1] as i8 as i64),
                3 => r_u16(bc, pc + 1).map(|v| v as i16 as i64),
                5 => r_i32(bc, pc + 1).map(|v| v as i64),
                6 => r_i32(bc, pc + 2).map(|v| v as i64),
                9 => r_u64(bc, pc + 1).map(|v| v as i64),
                _ => None,
            };
            Some(DecodedVmInst {
                pc_offset: pc,
                opcode: op,
                handler_va: spec.handler_va,
                byte_len: step,
                imm_i64,
                ffi_proto: None,
                mnemonic: spec.mnemonic.clone(),
            })
        }
    }
}

fn explore_vm_cfg_worklist(
    bc: &[u8],
    bc_header_len: usize,
    specs: &[OpcodeSpec],
    max_blocks: usize,
) -> (usize, Vec<NepVmBasicBlock>) {
    // Note: `[x19, #0x18]` in NEP Stack-VM points to `blob_va` (start of `NepVmFunctionHeader`),
    // so raw target offsets pushed on the stack are relative to `blob_va` and equal `bc_header_len + bc_pc`!
    let raw_to_bc_pc = |raw_tgt: i64| -> Option<usize> {
        let adj = raw_tgt - (bc_header_len as i64);
        if adj >= 0 && (adj as usize) < bc.len() {
            Some(adj as usize)
        } else {
            None
        }
    };

    let mut worklist: VecDeque<usize> = VecDeque::new();
    let mut discovered_leaders: BTreeSet<usize> = BTreeSet::new();
    worklist.push_back(0);
    discovered_leaders.insert(0);

    // Map `start_pc -> raw decoded linear run until terminator`
    let mut raw_runs: BTreeMap<usize, (Vec<DecodedVmInst>, Vec<usize>)> = BTreeMap::new();

    while let Some(leader_pc) = worklist.pop_front() {
        if raw_runs.contains_key(&leader_pc) || raw_runs.len() >= max_blocks || leader_pc >= bc.len() {
            continue;
        }

        let mut pc = leader_pc;
        let mut run_insts = Vec::new();
        let mut const_stack: Vec<Option<i64>> = Vec::new();
        let mut succs = Vec::new();
        let mut alloca_triples = 0usize;

        while pc < bc.len() && run_insts.len() < 512 {
            if pc != leader_pc && discovered_leaders.contains(&pc) {
                succs.push(pc);
                break;
            }

            // Compress massive repetitive 11-byte `PushImm32 -> AllocaStack -> StoreLocal64` prologue triples (keep first 4 per block)
            if pc + 11 <= bc.len()
                && specs[bc[pc] as usize].semantic == VmSemantic::PushImm32
                && specs[bc[pc + 5] as usize].semantic == VmSemantic::AllocaStack
                && specs[bc[pc + 6] as usize].semantic == VmSemantic::StoreLocal64
            {
                alloca_triples += 1;
                if alloca_triples > 4 {
                    pc += 11;
                    continue;
                }
            }

            let inst = match decode_single_vm_inst(bc, pc, specs) {
                Some(d) => d,
                None => break,
            };
            let sem = specs[inst.opcode as usize].semantic;
            let next_pc = pc + inst.byte_len;
            run_insts.push(inst.clone());

            match sem {
                VmSemantic::PushImm8
                | VmSemantic::PushImm16
                | VmSemantic::PushImm32
                | VmSemantic::PushImm64 => {
                    const_stack.push(inst.imm_i64);
                }
                VmSemantic::BranchStackTarget => {
                    if let Some(Some(tgt)) = const_stack.pop() {
                        if let Some(t) = raw_to_bc_pc(tgt) {
                            succs.push(t);
                            if discovered_leaders.insert(t) {
                                worklist.push_back(t);
                            }
                        }
                    }
                    break;
                }
                VmSemantic::CondBranchStackTargets => {
                    let _cond = const_stack.pop();
                    let f_tgt = const_stack.pop().flatten();
                    let t_tgt = const_stack.pop().flatten();
                    for tgt in [t_tgt, f_tgt].into_iter().flatten() {
                        if let Some(t) = raw_to_bc_pc(tgt) {
                            succs.push(t);
                            if discovered_leaders.insert(t) {
                                worklist.push_back(t);
                            }
                        }
                    }
                    break;
                }
                VmSemantic::FfiInvoke => {
                    // `op 0xa5`: pops `normal_pc` (`[VSP-8]`) and `unwind_pc` (`[VSP-16]`), then `callee` & args!
                    let normal_tgt = const_stack.pop().flatten();
                    let unwind_tgt = const_stack.pop().flatten();
                    for tgt in [normal_tgt, unwind_tgt].into_iter().flatten() {
                        if let Some(t) = raw_to_bc_pc(tgt) {
                            succs.push(t);
                            if discovered_leaders.insert(t) {
                                worklist.push_back(t);
                            }
                        }
                    }
                    break;
                }
                VmSemantic::VmRetFrame | VmSemantic::VmHaltExit => {
                    break;
                }
                VmSemantic::SkipInlineCString
                | VmSemantic::PrepareCallArgs
                | VmSemantic::NopOrHint => {}
                VmSemantic::LoadLocal32
                | VmSemantic::LoadLocal64
                | VmSemantic::FrameSlotAddr
                | VmSemantic::PushHelperAddr
                | VmSemantic::SubTableDispatch => {
                    // Reads from VFP frame or helper table, pushes 1 item onto operand stack (0 pops!)
                    const_stack.push(None);
                }
                VmSemantic::PopDiscard32
                | VmSemantic::PopDiscard64
                | VmSemantic::StoreLocal32
                | VmSemantic::StoreLocal64 => {
                    const_stack.pop();
                }
                VmSemantic::StorePtr8
                | VmSemantic::StorePtr16
                | VmSemantic::StorePtr32
                | VmSemantic::StorePtr64
                | VmSemantic::MemcpyStruct => {
                    const_stack.pop();
                    const_stack.pop();
                }
                VmSemantic::Select32 | VmSemantic::Select64 => {
                    const_stack.pop();
                    const_stack.pop();
                    const_stack.pop();
                    const_stack.push(None);
                }
                VmSemantic::AllocaStack
                | VmSemantic::LoadPtr8
                | VmSemantic::LoadPtr16
                | VmSemantic::LoadPtr32
                | VmSemantic::LoadPtr64
                | VmSemantic::ZExt
                | VmSemantic::SExt
                | VmSemantic::Trunc
                | VmSemantic::IntToFloat
                | VmSemantic::FloatToInt => {
                    const_stack.pop();
                    const_stack.push(None);
                }
                VmSemantic::FfiCall => {
                    if let Some(proto) = &inst.ffi_proto {
                        // Pops arguments + callee pointer
                        for _ in 0..(proto.arg_widths.len() + 1) {
                            const_stack.pop();
                        }
                        if !matches!(proto.ret_width, crate::ir::types::IrWidth::Void) {
                            const_stack.push(None);
                        }
                    } else {
                        const_stack.clear();
                    }
                }
                _ => {
                    // All remaining arithmetic, bitwise, shift, and comparison opcodes are binary (pop 2, push 1)
                    const_stack.pop();
                    const_stack.pop();
                    const_stack.push(None);
                }
            }

            pc = next_pc;
            if run_insts.len() == 512 && pc < bc.len() {
                succs.push(pc);
                if discovered_leaders.insert(pc) {
                    worklist.push_back(pc);
                }
                break;
            }
        }

        raw_runs.insert(leader_pc, (run_insts, succs));
    }

    // Split any run that was entered mid-block by a later-discovered branch target!
    let mut final_blocks: BTreeMap<usize, NepVmBasicBlock> = BTreeMap::new();
    for (&start_pc, (insts, succs)) in &raw_runs {
        let mut cur_start = start_pc;
        let mut cur_slice = Vec::new();
        for ins in insts {
            if ins.pc_offset != cur_start && discovered_leaders.contains(&ins.pc_offset) && !cur_slice.is_empty() {
                final_blocks.insert(
                    cur_start,
                    NepVmBasicBlock {
                        start_pc: cur_start,
                        instructions: std::mem::take(&mut cur_slice),
                        succ_pcs: vec![ins.pc_offset],
                    },
                );
                cur_start = ins.pc_offset;
            }
            cur_slice.push(ins.clone());
        }
        if !cur_slice.is_empty() {
            final_blocks.insert(
                cur_start,
                NepVmBasicBlock {
                    start_pc: cur_start,
                    instructions: cur_slice,
                    succ_pcs: succs.clone(),
                },
            );
        }
    }

    let total_decoded: usize = final_blocks.values().map(|b| b.instructions.len()).sum();
    (total_decoded, final_blocks.into_values().collect())
}

pub fn extract_and_explore_vm_functions(
    raw: &[u8],
    tree: &NepDecisionTreeMap,
    specs: &[OpcodeSpec],
) -> Option<Vec<NepVmFunction>> {
    if tree.vm_invoke_va == 0 || specs.len() < 256 {
        return None;
    }
    let mapper = ElfVaMapper::parse(raw)?;
    let &(p0_off, p0_va, p0_fsz) = mapper.loads.first()?;
    let code = raw.get(p0_off as usize..(p0_off + p0_fsz).min(raw.len() as u64) as usize)?;
    let n_ins = code.len() / 4;

    let mut funcs = Vec::new();
    let mut cached_cfg_by_blob: BTreeMap<u64, (usize, Vec<NepVmBasicBlock>)> = BTreeMap::new();

    for i in 0..n_ins {
        let ins = r_u32(code, i * 4).unwrap_or(0);
        if (ins & 0xFC00_0000) != 0x9400_0000 {
            continue;
        }
        let call_va = p0_va + (i * 4) as u64;
        let mut imm = (ins & 0x03FF_FFFF) as i64;
        if (imm & 0x0200_0000) != 0 {
            imm -= 0x0400_0000;
        }
        if ((call_va as i64 + imm * 4) as u64) != tree.vm_invoke_va {
            continue;
        }

        let mut reg_val = [0u64; 32];
        for k in i.saturating_sub(18)..i {
            let w = r_u32(code, k * 4).unwrap_or(0);
            let va = p0_va + (k * 4) as u64;
            if (w & 0x9F00_0000) == 0x9000_0000 {
                let rd = (w & 0x1F) as usize;
                let immlo = ((w >> 29) & 3) as i64;
                let immhi = ((w >> 5) & 0x7FFFF) as i64;
                let mut pg = (immhi << 2) | immlo;
                if (pg & (1 << 20)) != 0 {
                    pg -= 1 << 21;
                }
                reg_val[rd] = ((va & !0xFFF) as i64 + (pg << 12)) as u64;
            } else if (w & 0xFFC0_0000) == 0x9100_0000 {
                let rd = (w & 0x1F) as usize;
                let rn = ((w >> 5) & 0x1F) as usize;
                reg_val[rd] = reg_val[rn].wrapping_add(((w >> 10) & 0xFFF) as u64);
            } else if (w & 0xFFE0_0000) == 0x5280_0000 {
                reg_val[(w & 0x1F) as usize] = ((w >> 5) & 0xFFFF) as u64;
            } else if (w & 0xFFE0_0000) == 0x52A0_0000 {
                reg_val[(w & 0x1F) as usize] = (((w >> 5) & 0xFFFF) as u64) << 16;
            } else if (w & 0xFFE0_0000) == 0x7280_0000 {
                let rd = (w & 0x1F) as usize;
                reg_val[rd] = (reg_val[rd] & !0xFFFF) | (((w >> 5) & 0xFFFF) as u64);
            } else if (w & 0xFFE0_0000) == 0x72A0_0000 {
                let rd = (w & 0x1F) as usize;
                reg_val[rd] = (reg_val[rd] & !(0xFFFF << 16)) | ((((w >> 5) & 0xFFFF) as u64) << 16);
            } else if (w & 0xFFC0_03E0) == 0x3200_03E0 {
                let rd = (w & 0x1F) as usize;
                let imms = (w >> 10) & 0x3F;
                let immr = (w >> 16) & 0x3F;
                if immr == 0 && imms < 31 {
                    reg_val[rd] = (1u64 << (imms + 1)) - 1;
                }
            }
        }

        let blob_va = reg_val[1];
        let blob_sz = (reg_val[2] as usize).min(0x40000);
        let helper_va = reg_val[3];
        let helper_cnt = reg_val[4] as u32;
        if blob_va == 0 || blob_sz < 16 {
            continue;
        }
        let blob_off = match mapper.va_to_off(blob_va) {
            Some(o) if o + blob_sz <= raw.len() => o,
            _ => continue,
        };
        let blob = &raw[blob_off..blob_off + blob_sz];

        let total_frame_slots = r_u32(blob, 0).unwrap_or(0);
        let meta_id = r_u32(blob, 4).unwrap_or(0);
        let arg_count = r_u32(blob, 8).unwrap_or(0) as usize;
        if arg_count > 32 || 12 + arg_count * 4 >= blob.len() {
            continue;
        }
        let mut arg_sizes = Vec::with_capacity(arg_count);
        for a in 0..arg_count {
            arg_sizes.push(r_u32(blob, 12 + a * 4).unwrap_or(4));
        }

        let resolved_helpers = resolve_vm_helper_table(raw, helper_va, helper_cnt, meta_id);
        let bc_hdr_len = 12 + arg_count * 4;
        let bc = &blob[bc_hdr_len..];

        let (total_blob_inst_count, blocks) = cached_cfg_by_blob
            .entry(blob_va)
            .or_insert_with(|| explore_vm_cfg_worklist(bc, bc_hdr_len, specs, 4096))
            .clone();

        let mut wrapper_entry_va = call_va;
        for back in 1..=18 {
            if i >= back {
                let pw = r_u32(code, (i - back) * 4).unwrap_or(0);
                if pw == 0xD65F_03C0 || (pw & 0xFC00_0000) == 0x9400_0000 {
                    break;
                }
                if (pw & 0xFF80_03FF) == 0xD100_03FF || (pw & 0xFFC0_7FFF) == 0xA900_7BFD {
                    wrapper_entry_va = p0_va + ((i - back) * 4) as u64;
                }
            }
        }

        funcs.push(NepVmFunction {
            native_caller_va: wrapper_entry_va,
            bytecode_blob_va: blob_va,
            bytecode_blob_size: blob_sz,
            helper_table_va: helper_va,
            helper_count: helper_cnt,
            resolved_helpers,
            total_frame_slots,
            meta_id,
            arg_sizes,
            total_blob_inst_count,
            blocks,
        });
    }

    Some(funcs)
}
