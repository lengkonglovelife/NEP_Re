//! Full-CFG Symbolic Stack Lifter: `NepVmFunction` -> Typed Register `NEP-IR` v1.0.
//! Lifts every Worklist-discovered basic block, binds `meta_id`-decrypted external PLT & internal
//! helper symbols (`strcpy`, `fopen`, `fgets`, `sscanf`, `memset`, `.rodata` strings), and lowers
//! variable-length `FfiCall` (`0xa4`) / `FfiInvoke` (`0xa5`) with exact parameter types.

use crate::ir::types::{
    CallCallee, ExternalSymTarget, IrBinOp, IrBlock, IrCastKind, IrCmpOp, IrFunction, IrInst,
    IrModule, IrReg, IrVal, IrWidth,
};
use crate::nep_vm::cfg_explorer::NepVmFunction;
use crate::nep_vm::handler_analyzer::{OpcodeSpec, VmSemantic};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub fn lift_nep_vm_functions_to_ir(
    module_name: &str,
    vm_funcs: &[NepVmFunction],
    specs: &[OpcodeSpec],
) -> IrModule {
    let mut module = IrModule {
        module_name: module_name.to_string(),
        functions: Vec::new(),
    };

    for vf in vm_funcs {
        let fn_name = format!("nep_vm_sub_{:x}", vf.native_caller_va);
        let mut next_reg_id = (vf.arg_sizes.len() as u32) + 1;
        let mut alloc_reg = || -> IrReg {
            let r = IrReg(next_reg_id);
            next_reg_id += 1;
            r
        };

        let bc_hdr_len = (12 + vf.arg_sizes.len() * 4) as i64;
        let valid_block_pcs: BTreeSet<usize> = vf.blocks.iter().map(|b| b.start_pc).collect();
        let mut blocks: Vec<IrBlock> = Vec::new();
        let mut local_slot_map: BTreeMap<i64, i32> = BTreeMap::new();
        let mut cur_frame_cursor: i32 = 16;

        let map_vfp_slot =
            |slot_idx: i64, map: &mut BTreeMap<i64, i32>, cursor: &mut i32| -> i32 {
                *map.entry(slot_idx).or_insert_with(|| {
                    let off = *cursor;
                    *cursor += 8;
                    off
                })
            };

        for (blk_idx, vm_blk) in vf.blocks.iter().enumerate() {
            let mut cur_insts: Vec<IrInst> = Vec::new();
            let mut sym_stack: Vec<IrVal> = Vec::new();
            let mut reg_imm_hint: HashMap<IrReg, i64> = HashMap::new();
            let mut reg_sym_hint: HashMap<IrReg, ExternalSymTarget> = HashMap::new();
            let mut last_cond_flag: Option<IrVal> = None;

            let pop_val = |stk: &mut Vec<IrVal>, slot_cursor: &mut i32| -> IrVal {
                if let Some(v) = stk.pop() {
                    v
                } else {
                    let off = *slot_cursor;
                    *slot_cursor += 8;
                    IrVal::FrameAddr(off)
                }
            };

            let resolve_const = |v: IrVal, hints: &HashMap<IrReg, i64>| -> Option<i64> {
                match v {
                    IrVal::Imm(i) => Some(i),
                    IrVal::Reg(r) => hints.get(&r).copied(),
                    _ => None,
                }
            };

            for vins in &vm_blk.instructions {
                let spec = &specs[vins.opcode as usize];
                let imm = vins.imm_i64.unwrap_or(0);

                match spec.semantic {
                    VmSemantic::SkipInlineCString | VmSemantic::NopOrHint => {}
                    VmSemantic::PopDiscard32 | VmSemantic::PopDiscard64 | VmSemantic::PrepareCallArgs => {
                        let _ = sym_stack.pop();
                    }
                    VmSemantic::PushImm8 | VmSemantic::PushImm16 | VmSemantic::PushImm32 => {
                        let dst = alloc_reg();
                        reg_imm_hint.insert(dst, imm);
                        cur_insts.push(IrInst::Assign {
                            dst,
                            width: IrWidth::I32,
                            val: IrVal::Imm(imm),
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::PushImm64 => {
                        let dst = alloc_reg();
                        reg_imm_hint.insert(dst, imm);
                        cur_insts.push(IrInst::Assign {
                            dst,
                            width: IrWidth::I64,
                            val: IrVal::Imm(imm),
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::PushHelperAddr => {
                        let hidx = imm.unsigned_abs() as usize;
                        let target = vf
                            .resolved_helpers
                            .get(hidx)
                            .cloned()
                            .unwrap_or_else(|| ExternalSymTarget::Unresolved {
                                name: format!("nep_helper_{}", hidx),
                                helper_index: hidx as u32,
                            });
                        let dst = alloc_reg();
                        reg_sym_hint.insert(dst, target.clone());
                        cur_insts.push(IrInst::GlobalAddr { dst, target });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::AllocaStack => {
                        let popped_sz = sym_stack
                            .pop()
                            .and_then(|v| resolve_const(v, &reg_imm_hint))
                            .unwrap_or(8);
                        let sz = (popped_sz.unsigned_abs() as u32).clamp(4, 256);
                        let aligned = (sz + 7) & !7;
                        let off = cur_frame_cursor;
                        cur_frame_cursor += aligned as i32;
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Alloca {
                            dst,
                            byte_size: aligned,
                            frame_offset: off,
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::MemcpyStruct => {
                        let sz = (imm.unsigned_abs() as u32).clamp(4, 4096);
                        let src_ptr = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let dst_ptr = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        cur_insts.push(IrInst::CallNative {
                            dst: None,
                            ret_width: IrWidth::Void,
                            callee: CallCallee::Direct(ExternalSymTarget::PltImport {
                                name: "memcpy".into(),
                                plt_va: 0x83d0,
                            }),
                            args: vec![
                                (dst_ptr, IrWidth::Ptr),
                                (src_ptr, IrWidth::Ptr),
                                (IrVal::Imm(sz as i64), IrWidth::I64),
                            ],
                        });
                    }
                    VmSemantic::LoadLocal32 | VmSemantic::LoadLocal64 => {
                        let w = if spec.semantic == VmSemantic::LoadLocal64 {
                            IrWidth::I64
                        } else {
                            IrWidth::I32
                        };
                        let dst = alloc_reg();
                        if imm < 0 {
                            let arg_idx = ((-imm) as u32 / 2) as usize;
                            let areg = IrReg(arg_idx.min(7) as u32);
                            cur_insts.push(IrInst::Assign {
                                dst,
                                width: w,
                                val: IrVal::Reg(areg),
                            });
                        } else {
                            let slot_off =
                                map_vfp_slot(imm, &mut local_slot_map, &mut cur_frame_cursor);
                            cur_insts.push(IrInst::Load {
                                dst,
                                width: w,
                                addr: IrVal::FrameAddr(slot_off),
                            });
                        }
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::StoreLocal32 | VmSemantic::StoreLocal64 => {
                        let w = if spec.semantic == VmSemantic::StoreLocal64 {
                            IrWidth::I64
                        } else {
                            IrWidth::I32
                        };
                        let val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let slot_off = map_vfp_slot(imm, &mut local_slot_map, &mut cur_frame_cursor);
                        cur_insts.push(IrInst::Store {
                            width: w,
                            addr: IrVal::FrameAddr(slot_off),
                            val,
                        });
                    }
                    VmSemantic::FrameSlotAddr => {
                        let slot_off = map_vfp_slot(imm, &mut local_slot_map, &mut cur_frame_cursor);
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Assign {
                            dst,
                            width: IrWidth::Ptr,
                            val: IrVal::FrameAddr(slot_off),
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::LoadPtr8
                    | VmSemantic::LoadPtr16
                    | VmSemantic::LoadPtr32
                    | VmSemantic::LoadPtr64 => {
                        let w = match spec.semantic {
                            VmSemantic::LoadPtr8 => IrWidth::I8,
                            VmSemantic::LoadPtr16 => IrWidth::I16,
                            VmSemantic::LoadPtr64 => IrWidth::I64,
                            _ => IrWidth::I32,
                        };
                        let addr = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Load { dst, width: w, addr });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::StorePtr8
                    | VmSemantic::StorePtr16
                    | VmSemantic::StorePtr32
                    | VmSemantic::StorePtr64 => {
                        let w = match spec.semantic {
                            VmSemantic::StorePtr8 => IrWidth::I8,
                            VmSemantic::StorePtr16 => IrWidth::I16,
                            VmSemantic::StorePtr64 => IrWidth::I64,
                            _ => IrWidth::I32,
                        };
                        let val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let addr = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        cur_insts.push(IrInst::Store {
                            width: w,
                            addr,
                            val,
                        });
                    }
                    VmSemantic::FRem32 | VmSemantic::FRem64 => {
                        let is64 = spec.semantic == VmSemantic::FRem64;
                        let fw = if is64 { IrWidth::F64 } else { IrWidth::F32 };
                        let rhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let lhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(dst),
                            ret_width: fw,
                            callee: CallCallee::Direct(ExternalSymTarget::PltImport {
                                name: if is64 { "fmod".into() } else { "fmodf".into() },
                                plt_va: if is64 { 0x8150 } else { 0x8080 },
                            }),
                            args: vec![(lhs, fw), (rhs, fw)],
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::Add32
                    | VmSemantic::Add64
                    | VmSemantic::Sub32
                    | VmSemantic::Sub64
                    | VmSemantic::Mul32
                    | VmSemantic::Mul64
                    | VmSemantic::SDiv32
                    | VmSemantic::SDiv64
                    | VmSemantic::UDiv32
                    | VmSemantic::UDiv64
                    | VmSemantic::SRem32
                    | VmSemantic::URem32
                    | VmSemantic::And32
                    | VmSemantic::And64
                    | VmSemantic::Or32
                    | VmSemantic::Or64
                    | VmSemantic::Xor32
                    | VmSemantic::Xor64
                    | VmSemantic::Shl32
                    | VmSemantic::Shl64
                    | VmSemantic::Lsr32
                    | VmSemantic::Lsr64
                    | VmSemantic::Asr32
                    | VmSemantic::Asr64
                    | VmSemantic::FAdd32
                    | VmSemantic::FAdd64
                    | VmSemantic::FSub32
                    | VmSemantic::FSub64
                    | VmSemantic::FMul32
                    | VmSemantic::FMul64
                    | VmSemantic::FDiv32
                    | VmSemantic::FDiv64 => {
                        let rhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let lhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let (bop, w) = match spec.semantic {
                            VmSemantic::Add64 => (IrBinOp::Add, IrWidth::I64),
                            VmSemantic::Add32 => (IrBinOp::Add, IrWidth::I32),
                            VmSemantic::Sub64 => (IrBinOp::Sub, IrWidth::I64),
                            VmSemantic::Sub32 => (IrBinOp::Sub, IrWidth::I32),
                            VmSemantic::Mul64 => (IrBinOp::Mul, IrWidth::I64),
                            VmSemantic::Mul32 => (IrBinOp::Mul, IrWidth::I32),
                            VmSemantic::SDiv64 => (IrBinOp::SDiv, IrWidth::I64),
                            VmSemantic::SDiv32 => (IrBinOp::SDiv, IrWidth::I32),
                            VmSemantic::UDiv64 => (IrBinOp::UDiv, IrWidth::I64),
                            VmSemantic::UDiv32 => (IrBinOp::UDiv, IrWidth::I32),
                            VmSemantic::SRem32 => (IrBinOp::SRem, IrWidth::I32),
                            VmSemantic::URem32 => (IrBinOp::URem, IrWidth::I32),
                            VmSemantic::And64 => (IrBinOp::And, IrWidth::I64),
                            VmSemantic::And32 => (IrBinOp::And, IrWidth::I32),
                            VmSemantic::Or64 => (IrBinOp::Or, IrWidth::I64),
                            VmSemantic::Or32 => (IrBinOp::Or, IrWidth::I32),
                            VmSemantic::Xor64 => (IrBinOp::Xor, IrWidth::I64),
                            VmSemantic::Xor32 => (IrBinOp::Xor, IrWidth::I32),
                            VmSemantic::Shl64 => (IrBinOp::Shl, IrWidth::I64),
                            VmSemantic::Shl32 => (IrBinOp::Shl, IrWidth::I32),
                            VmSemantic::Lsr64 => (IrBinOp::Lsr, IrWidth::I64),
                            VmSemantic::Lsr32 => (IrBinOp::Lsr, IrWidth::I32),
                            VmSemantic::Asr64 => (IrBinOp::Asr, IrWidth::I64),
                            VmSemantic::Asr32 => (IrBinOp::Asr, IrWidth::I32),
                            VmSemantic::FAdd32 => (IrBinOp::FAdd, IrWidth::F32),
                            VmSemantic::FAdd64 => (IrBinOp::FAdd, IrWidth::F64),
                            VmSemantic::FSub32 => (IrBinOp::FSub, IrWidth::F32),
                            VmSemantic::FSub64 => (IrBinOp::FSub, IrWidth::F64),
                            VmSemantic::FMul32 => (IrBinOp::FMul, IrWidth::F32),
                            VmSemantic::FMul64 => (IrBinOp::FMul, IrWidth::F64),
                            VmSemantic::FDiv32 => (IrBinOp::FDiv, IrWidth::F32),
                            _ => (IrBinOp::FDiv, IrWidth::F64),
                        };
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::BinOp {
                            op: bop,
                            width: w,
                            dst,
                            lhs,
                            rhs,
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::CmpEq
                    | VmSemantic::CmpNe
                    | VmSemantic::CmpSlt
                    | VmSemantic::CmpSle
                    | VmSemantic::CmpUlt
                    | VmSemantic::CmpUle
                    | VmSemantic::FCmp => {
                        // Hardware verified (`0x44384 -> 0x44aa0`): `w9 = [VSP-4]` (1st pop), `w10 = [VSP-8]` (2nd pop), `cmp w9, w10`!
                        let lhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let rhs = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let (cop, w) = if spec.semantic == VmSemantic::FCmp {
                            let fc = match vins.opcode & 3 {
                                0 => IrCmpOp::FEq,
                                1 => IrCmpOp::FLt,
                                _ => IrCmpOp::FLe,
                            };
                            (
                                fc,
                                if spec.pop_bytes >= 16 { IrWidth::F64 } else { IrWidth::F32 },
                            )
                        } else {
                            let c = match spec.semantic {
                                VmSemantic::CmpEq => IrCmpOp::Eq,
                                VmSemantic::CmpNe => IrCmpOp::Ne,
                                VmSemantic::CmpSlt => IrCmpOp::Slt,
                                VmSemantic::CmpSle => IrCmpOp::Sle,
                                VmSemantic::CmpUlt => IrCmpOp::Ult,
                                _ => IrCmpOp::Ule,
                            };
                            (
                                c,
                                if spec.pop_bytes >= 16 { IrWidth::I64 } else { IrWidth::I32 },
                            )
                        };
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Cmp {
                            op: cop,
                            width: w,
                            dst,
                            lhs,
                            rhs,
                        });
                        let bool_dst = alloc_reg();
                        cur_insts.push(IrInst::Cast {
                            kind: IrCastKind::Trunc,
                            dst: bool_dst,
                            from_width: IrWidth::I32,
                            to_width: IrWidth::I1,
                            src: IrVal::Reg(dst),
                        });
                        last_cond_flag = Some(IrVal::Reg(bool_dst));
                        sym_stack.push(IrVal::Reg(bool_dst));
                    }
                    VmSemantic::ZExt
                    | VmSemantic::SExt
                    | VmSemantic::Trunc
                    | VmSemantic::IntToFloat
                    | VmSemantic::FloatToInt => {
                        let src = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let (kind, from_w, to_w) = match spec.semantic {
                            VmSemantic::SExt => (
                                IrCastKind::SExt,
                                IrWidth::I32,
                                if spec.push_bytes >= 8 { IrWidth::I64 } else { IrWidth::I32 },
                            ),
                            VmSemantic::Trunc => (
                                IrCastKind::Trunc,
                                if spec.pop_bytes >= 8 { IrWidth::I64 } else { IrWidth::I32 },
                                IrWidth::I32,
                            ),
                            VmSemantic::IntToFloat => (
                                IrCastKind::IntToFloat,
                                IrWidth::I32,
                                if spec.push_bytes >= 8 { IrWidth::F64 } else { IrWidth::F32 },
                            ),
                            VmSemantic::FloatToInt => (
                                IrCastKind::FloatToInt,
                                if spec.pop_bytes >= 8 { IrWidth::F64 } else { IrWidth::F32 },
                                IrWidth::I32,
                            ),
                            _ => (
                                IrCastKind::ZExt,
                                IrWidth::I32,
                                if spec.push_bytes >= 8 { IrWidth::I64 } else { IrWidth::I32 },
                            ),
                        };
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Cast {
                            kind,
                            dst,
                            from_width: from_w,
                            to_width: to_w,
                            src,
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::FfiCall | VmSemantic::FfiInvoke => {
                        let is_invoke = spec.semantic == VmSemantic::FfiInvoke;
                        let normal_next_val = if is_invoke {
                            let n = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            let _unwind = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            Some(n)
                        } else {
                            None
                        };

                        let callee_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let callee = match callee_val {
                            IrVal::Reg(r) => {
                                if let Some(sym) = reg_sym_hint.get(&r) {
                                    CallCallee::Direct(sym.clone())
                                } else {
                                    CallCallee::Indirect(callee_val)
                                }
                            }
                            _ => CallCallee::Indirect(callee_val),
                        };

                        let (arg_widths, ret_w, has_sret) = match &vins.ffi_proto {
                            Some(p) => (p.arg_widths.clone(), p.ret_width, p.has_sret_ptr),
                            None => (Vec::new(), IrWidth::I64, false),
                        };
                        if has_sret {
                            let _sret_buf = sym_stack.pop();
                        }

                        let mut call_args = Vec::with_capacity(arg_widths.len());
                        for &aw in arg_widths.iter().rev() {
                            let av = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            call_args.push((av, aw));
                        }
                        call_args.reverse();

                        let dst_opt = if ret_w == IrWidth::Void {
                            None
                        } else {
                            let d = alloc_reg();
                            sym_stack.push(IrVal::Reg(d));
                            Some(d)
                        };

                        cur_insts.push(IrInst::CallNative {
                            dst: dst_opt,
                            ret_width: ret_w,
                            callee,
                            args: call_args,
                        });

                        if let Some(n_val) = normal_next_val {
                            let n_lbl = resolve_const(n_val, &reg_imm_hint)
                                .map(|p| p - bc_hdr_len)
                                .filter(|&p| p >= 0 && valid_block_pcs.contains(&(p as usize)))
                                .map(|p| format!("L_bc_{:04x}", p as usize))
                                .unwrap_or_else(|| "L_vm_exit".into());
                            cur_insts.push(IrInst::Jump {
                                target_label: n_lbl,
                            });
                        }
                    }
                    VmSemantic::SubTableDispatch => {
                        if vins.opcode == 0xfe {
                            let src = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            let dst = alloc_reg();
                            let (kind, fw, tw) = match crate::nep_vm::subtable_analyzer::decode_op_fe_subindex(imm as u8) {
                                crate::nep_vm::subtable_analyzer::FeSubCastOp::BoolToF32 => (IrCastKind::IntToFloat, IrWidth::I32, IrWidth::F32),
                                crate::nep_vm::subtable_analyzer::FeSubCastOp::BoolToF64 => (IrCastKind::IntToFloat, IrWidth::I32, IrWidth::F64),
                                crate::nep_vm::subtable_analyzer::FeSubCastOp::F32ToF64 => (IrCastKind::ZExt, IrWidth::F32, IrWidth::F64),
                                crate::nep_vm::subtable_analyzer::FeSubCastOp::F64ToF32 => (IrCastKind::Trunc, IrWidth::F64, IrWidth::F32),
                                crate::nep_vm::subtable_analyzer::FeSubCastOp::GenericCast(k, f, t) => (k, f, t),
                            };
                            cur_insts.push(IrInst::Cast {
                                kind,
                                dst,
                                from_width: fw,
                                to_width: tw,
                                src,
                            });
                            sym_stack.push(IrVal::Reg(dst));
                        } else {
                            // `op 0xfd`: 8-way `AtomicCmpXchg(ptr, expected, desired)`
                            let desired = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            let expected = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            let ptr = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                            let dst = alloc_reg();
                            cur_insts.push(IrInst::CallNative {
                                dst: Some(dst),
                                ret_width: IrWidth::I32,
                                callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                    name: format!("nep_atomic_cmpxchg_sub0x{:x}", imm as u32),
                                    helper_index: imm.unsigned_abs() as u32,
                                }),
                                args: vec![
                                    (ptr, IrWidth::Ptr),
                                    (expected, IrWidth::I64),
                                    (desired, IrWidth::I64),
                                ],
                            });
                            sym_stack.push(IrVal::Reg(dst));
                        }
                    }
                    VmSemantic::Select32 | VmSemantic::Select64 => {
                        let w = if spec.semantic == VmSemantic::Select64 {
                            IrWidth::I64
                        } else {
                            IrWidth::I32
                        };
                        let cond_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let false_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let true_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let dst = alloc_reg();
                        cur_insts.push(IrInst::Select {
                            dst,
                            width: w,
                            cond: cond_val,
                            true_val,
                            false_val,
                        });
                        sym_stack.push(IrVal::Reg(dst));
                    }
                    VmSemantic::CondBranchStackTargets => {
                        // Hardware verified (`0x44f6c`): `[VSP-4]=cond(w9)`, `[VSP-12]=true_tgt(x10)`, `[VSP-20]=false_tgt(x8)`, `csel x8, x10, x8, ne`!
                        let cond_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let t_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let f_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let cond_use = if matches!(cond_val, IrVal::FrameAddr(_)) {
                            last_cond_flag.unwrap_or(cond_val)
                        } else {
                            cond_val
                        };
                        let true_lbl = resolve_const(t_val, &reg_imm_hint)
                            .map(|p| p - bc_hdr_len)
                            .filter(|&p| p >= 0 && valid_block_pcs.contains(&(p as usize)))
                            .map(|p| format!("L_bc_{:04x}", p as usize))
                            .unwrap_or_else(|| "L_vm_exit".to_string());
                        let false_lbl = resolve_const(f_val, &reg_imm_hint)
                            .map(|p| p - bc_hdr_len)
                            .filter(|&p| p >= 0 && valid_block_pcs.contains(&(p as usize)))
                            .map(|p| format!("L_bc_{:04x}", p as usize))
                            .unwrap_or_else(|| "L_vm_exit".to_string());
                        cur_insts.push(IrInst::CondJump {
                            cond: cond_use,
                            true_label: true_lbl,
                            false_label: false_lbl,
                        });
                    }
                    VmSemantic::BranchStackTarget => {
                        let t_val = pop_val(&mut sym_stack, &mut cur_frame_cursor);
                        let lbl = resolve_const(t_val, &reg_imm_hint)
                            .map(|p| p - bc_hdr_len)
                            .filter(|&p| p >= 0 && valid_block_pcs.contains(&(p as usize)))
                            .map(|p| format!("L_bc_{:04x}", p as usize))
                            .unwrap_or_else(|| "L_vm_exit".to_string());
                        cur_insts.push(IrInst::Jump { target_label: lbl });
                    }
                    VmSemantic::VmRetFrame | VmSemantic::VmHaltExit => {
                        let rval = sym_stack.pop();
                        let rw = if spec.semantic == VmSemantic::VmHaltExit && imm > 0 {
                            crate::nep_vm::subtable_analyzer::decode_ret_type_tag_width(imm)
                        } else if rval.is_some() {
                            IrWidth::I64
                        } else {
                            IrWidth::Void
                        };
                        cur_insts.push(IrInst::Ret {
                            val: if rw == IrWidth::Void { None } else { rval },
                            width: rw,
                        });
                    }
                }
            }

            // Ensure every IR basic block ends with an explicit terminator
            let has_term = cur_insts
                .last()
                .map(|i| {
                    matches!(
                        i,
                        IrInst::Ret { .. } | IrInst::Jump { .. } | IrInst::CondJump { .. }
                    )
                })
                .unwrap_or(false);
            if !has_term {
                if let Some(&fall_pc) = vm_blk.succ_pcs.first() {
                    if valid_block_pcs.contains(&fall_pc) {
                        cur_insts.push(IrInst::Jump {
                            target_label: format!("L_bc_{:04x}", fall_pc),
                        });
                    } else {
                        cur_insts.push(IrInst::Ret {
                            val: sym_stack.pop(),
                            width: IrWidth::I64,
                        });
                    }
                } else {
                    cur_insts.push(IrInst::Ret {
                        val: sym_stack.pop(),
                        width: IrWidth::I64,
                    });
                }
            }

            blocks.push(IrBlock {
                id: blk_idx,
                label: format!("L_bc_{:04x}", vm_blk.start_pc),
                bc_offset: vm_blk.start_pc,
                insts: cur_insts,
            });
        }

        let needs_exit = blocks.iter().any(|b| {
            b.insts.iter().any(|ins| match ins {
                IrInst::Jump { target_label } => target_label == "L_vm_exit",
                IrInst::CondJump {
                    true_label,
                    false_label,
                    ..
                } => true_label == "L_vm_exit" || false_label == "L_vm_exit",
                _ => false,
            })
        });
        if needs_exit {
            let eid = blocks.len();
            blocks.push(IrBlock {
                id: eid,
                label: "L_vm_exit".into(),
                bc_offset: vf.bytecode_blob_size,
                insts: vec![IrInst::Ret {
                    val: Some(IrVal::Imm(0)),
                    width: IrWidth::I64,
                }],
            });
        }

        let aligned_frame = ((cur_frame_cursor as u32 + 31) & !15).max(64);
        module.functions.push(IrFunction {
            name: fn_name,
            origin_va: vf.native_caller_va,
            arg_count: vf.arg_sizes.len(),
            frame_bytes: aligned_frame,
            blocks,
        });
    }

    module
}
