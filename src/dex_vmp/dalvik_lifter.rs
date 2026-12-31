//! Authentic Dalvik-to-`NEP-IR` Lifter for YiDun DEX-VMP (`Utils.rL` + `zlsioh.dat` `Section[0]`).
//! Replaces simple dispatch wrapper stubs with the *true* extracted Dalvik method bodies from
//! `zlsioh.dat`, lifting Dalvik virtual registers (`v0..vN`), branches, arithmetic, field accesses,
//! and method invocations into typed `NEP-IR` so `asm_emitter` & `c_emitter` compile authentic
//! Native ARM64 JNI implementations and readable C pseudocode!

use crate::dex_vmp::dalvik_decoder::{decode_dalvik_stream, DalvikInst, DalvikOpKind};
use crate::dex_vmp::dex_code_patcher::DexPoolView;
use crate::dex_vmp::zlsioh_unpacker::ZlsiohUnpackReport;
use crate::ir::types::{
    CallCallee, ExternalSymTarget, IrBinOp, IrBlock, IrCmpOp, IrFunction, IrInst, IrModule, IrReg,
    IrVal, IrWidth,
};
use crate::scanner::dex_scan::VmpMethodHit;
use crate::util::json_fmt::{jstr, jstr_list};
use std::collections::{BTreeSet, HashMap};

fn sanitize_jni_ident(s: &str) -> String {
    let stripped = s.trim_start_matches('L').trim_end_matches(';');
    stripped
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

pub fn build_authentic_dex_vmp_ir_and_ledger(
    module_name: &str,
    hits: &[VmpMethodHit],
    zlsioh: Option<&ZlsiohUnpackReport>,
) -> (IrModule, String) {
    let mut rec_by_rl_id: HashMap<u32, (_, Vec<DalvikInst>)> = HashMap::new();
    let hidden_pool = zlsioh
        .and_then(|z| z.section1_decrypted_decompressed.as_deref())
        .and_then(DexPoolView::parse);
    if let Some(zrep) = zlsioh {
        for rec in &zrep.extracted_code_records {
            let decoded = decode_dalvik_stream(&rec.insns_u16);
            rec_by_rl_id
                .entry(rec.method_rl_id)
                .or_insert((rec.clone(), decoded));
        }
    }

    let mut ir_funcs = Vec::new();
    let mut ledger_json = String::from("[\n");
    let mut used_names: HashMap<String, usize> = HashMap::new();

    for (idx, h) in hits.iter().enumerate() {
        let base_fn = format!(
            "Java_{}_{}",
            sanitize_jni_ident(&h.class_name),
            sanitize_jni_ident(&h.method_name)
        );
        let cnt = used_names.entry(base_fn.clone()).or_insert(0);
        let fn_name = if *cnt == 0 {
            base_fn
        } else {
            format!("{}_ovl{}", base_fn, *cnt)
        };
        *cnt += 1;

        let rl_id = h
            .inferred_vm_id
            .filter(|&x| x >= 0)
            .map(|x| x as u32)
            .unwrap_or(idx as u32);

        let ret_ch = h.shorty.chars().next().unwrap_or('V');
        let ret_w = match ret_ch {
            'V' => IrWidth::Void,
            'J' => IrWidth::I64,
            'F' => IrWidth::F32,
            'D' => IrWidth::F64,
            'L' => IrWidth::Ptr,
            _ => IrWidth::I32,
        };

        let jni_param_cnt = (2 + h.shorty.len().saturating_sub(1)).min(8);

        if let Some((rec, d_insts)) = rec_by_rl_id.get(&rl_id) {
            // Write entry to Dalvik recovery JSON ledger
            let dis_lines: Vec<String> = d_insts
                .iter()
                .map(|di| format!("0x{:04x}: {}", di.pc_u16, di.text))
                .collect();
            ledger_json.push_str(&format!(
                "  {{\"record_idx\":{},\"zlsioh_shorty\":{},\"access_flags\":\"0x{:x}\",\"class\":{},\"method\":{},\"shorty\":{},\"rl_id\":{},\"registers\":{},\"ins\":{},\"outs\":{},\"tries\":{},\"insns_u16_count\":{},\"dalvik_disasm\":{}}}",
                rec.record_index,
                jstr(&rec.shorty),
                rec.access_flags,
                jstr(&h.class_name),
                jstr(&h.method_name),
                jstr(&h.shorty),
                rl_id,
                rec.registers_size,
                rec.ins_size,
                rec.outs_size,
                rec.tries_size,
                rec.insns_u16.len(),
                jstr_list(&dis_lines)
            ));
            if idx + 1 < hits.len() {
                ledger_json.push(',');
            }
            ledger_json.push('\n');

            // Lift real Dalvik stream into `NEP-IR`!
            // Mapping: IrReg(0) = JNIEnv*, IrReg(1) = jobject/jclass, IrReg(2..) = incoming args;
            // Dalvik `vK` maps to `IrReg(16 + K)`, `last_result` maps to `IrReg(15)`.
            let dreg = |v: u8| -> IrReg { IrReg(16 + (v as u32)) };
            let res_reg = IrReg(15);
            let mut tmp_id = 16 + (rec.registers_size as u32).max(16) + 4;
            let mut alloc_tmp = || -> IrReg {
                let r = IrReg(tmp_id);
                tmp_id += 1;
                r
            };

            let valid_pcs: BTreeSet<usize> = d_insts.iter().map(|d| d.pc_u16).collect();
            let mut leaders: BTreeSet<usize> = BTreeSet::new();
            leaders.insert(0);
            for (di_i, di) in d_insts.iter().enumerate() {
                match di.kind {
                    DalvikOpKind::Goto { target_pc }
                    | DalvikOpKind::IfCmp { target_pc, .. }
                    | DalvikOpKind::IfZero { target_pc, .. } => {
                        if valid_pcs.contains(&target_pc) {
                            leaders.insert(target_pc);
                        }
                        if let Some(nxt) = d_insts.get(di_i + 1) {
                            leaders.insert(nxt.pc_u16);
                        }
                    }
                    DalvikOpKind::ReturnVoid | DalvikOpKind::Return { .. } => {
                        if let Some(nxt) = d_insts.get(di_i + 1) {
                            leaders.insert(nxt.pc_u16);
                        }
                    }
                    _ => {}
                }
            }

            let mut blocks: Vec<IrBlock> = Vec::new();
            let mut cur_insts: Vec<IrInst> = Vec::new();
            let mut cur_pc = 0usize;

            // Bind incoming JNI parameters (`IrReg(1..jni_param_cnt)`) into Dalvik parameter registers (`v[regs - ins .. regs]`)
            let p_start = rec.registers_size.saturating_sub(rec.ins_size);
            for p_i in 0..(rec.ins_size as usize).min(jni_param_cnt.saturating_sub(1)) {
                cur_insts.push(IrInst::Assign {
                    dst: dreg((p_start as usize + p_i) as u8),
                    width: IrWidth::I64,
                    val: IrVal::Reg(IrReg((1 + p_i) as u32)),
                });
            }

            for (di_i, di) in d_insts.iter().enumerate() {
                if di_i > 0 && leaders.contains(&di.pc_u16) {
                    let bid = blocks.len();
                    blocks.push(IrBlock {
                        id: bid,
                        label: format!("L_dex_{:04x}", cur_pc),
                        bc_offset: cur_pc,
                        insts: std::mem::take(&mut cur_insts),
                    });
                    cur_pc = di.pc_u16;
                }

                match &di.kind {
                    DalvikOpKind::Nop => {}
                    DalvikOpKind::Move { dst, src, is_wide } => {
                        cur_insts.push(IrInst::Assign {
                            dst: dreg(*dst),
                            width: if *is_wide { IrWidth::I64 } else { IrWidth::I32 },
                            val: IrVal::Reg(dreg(*src)),
                        });
                    }
                    DalvikOpKind::MoveResult { dst, is_wide } => {
                        cur_insts.push(IrInst::Assign {
                            dst: dreg(*dst),
                            width: if *is_wide { IrWidth::I64 } else { IrWidth::Ptr },
                            val: IrVal::Reg(res_reg),
                        });
                    }
                    DalvikOpKind::ReturnVoid => {
                        cur_insts.push(IrInst::Ret {
                            val: None,
                            width: IrWidth::Void,
                        });
                    }
                    DalvikOpKind::Return { src, is_wide } => {
                        cur_insts.push(IrInst::Ret {
                            val: Some(IrVal::Reg(dreg(*src))),
                            width: if *is_wide { IrWidth::I64 } else { ret_w },
                        });
                    }
                    DalvikOpKind::Const { dst, imm, is_wide } => {
                        cur_insts.push(IrInst::Assign {
                            dst: dreg(*dst),
                            width: if *is_wide { IrWidth::I64 } else { IrWidth::I32 },
                            val: IrVal::Imm(*imm),
                        });
                    }
                    DalvikOpKind::ConstString { dst, string_idx } => {
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(dreg(*dst)),
                            ret_width: IrWidth::Ptr,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_resolve_const_string_0x{:04x}", string_idx),
                                helper_index: *string_idx,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Imm(*string_idx as i64), IrWidth::I32),
                            ],
                        });
                    }
                    DalvikOpKind::NewInstance { dst, type_idx } => {
                        let tsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.type_symbol(*type_idx))
                            .unwrap_or_else(|| format!("type_0x{:04x}", type_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(dreg(*dst)),
                            ret_width: IrWidth::Ptr,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_alloc_{}", tsym),
                                helper_index: *type_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Imm(*type_idx as i64), IrWidth::I32),
                            ],
                        });
                    }
                    DalvikOpKind::CheckCast { reg, type_idx } => {
                        let tsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.type_symbol(*type_idx))
                            .unwrap_or_else(|| format!("type_0x{:04x}", type_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: None,
                            ret_width: IrWidth::Void,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_check_cast_{}", tsym),
                                helper_index: *type_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Reg(dreg(*reg)), IrWidth::Ptr),
                            ],
                        });
                    }
                    DalvikOpKind::InstanceGet { dst, obj, field_idx } => {
                        let fsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.field_symbol(*field_idx))
                            .unwrap_or_else(|| format!("field_0x{:04x}", field_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(dreg(*dst)),
                            ret_width: IrWidth::I64,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_iget_{}", fsym),
                                helper_index: *field_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Reg(dreg(*obj)), IrWidth::Ptr),
                                (IrVal::Imm(*field_idx as i64), IrWidth::I32),
                            ],
                        });
                    }
                    DalvikOpKind::InstancePut { src, obj, field_idx } => {
                        let fsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.field_symbol(*field_idx))
                            .unwrap_or_else(|| format!("field_0x{:04x}", field_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: None,
                            ret_width: IrWidth::Void,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_iput_{}", fsym),
                                helper_index: *field_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Reg(dreg(*obj)), IrWidth::Ptr),
                                (IrVal::Imm(*field_idx as i64), IrWidth::I32),
                                (IrVal::Reg(dreg(*src)), IrWidth::I64),
                            ],
                        });
                    }
                    DalvikOpKind::StaticGet { dst, field_idx } => {
                        let fsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.field_symbol(*field_idx))
                            .unwrap_or_else(|| format!("field_0x{:04x}", field_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(dreg(*dst)),
                            ret_width: IrWidth::I64,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_sget_{}", fsym),
                                helper_index: *field_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Imm(*field_idx as i64), IrWidth::I32),
                            ],
                        });
                    }
                    DalvikOpKind::StaticPut { src, field_idx } => {
                        let fsym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.field_symbol(*field_idx))
                            .unwrap_or_else(|| format!("field_0x{:04x}", field_idx));
                        cur_insts.push(IrInst::CallNative {
                            dst: None,
                            ret_width: IrWidth::Void,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: format!("jni_sput_{}", fsym),
                                helper_index: *field_idx as u32,
                            }),
                            args: vec![
                                (IrVal::Reg(IrReg(0)), IrWidth::Ptr),
                                (IrVal::Imm(*field_idx as i64), IrWidth::I32),
                                (IrVal::Reg(dreg(*src)), IrWidth::I64),
                            ],
                        });
                    }
                    DalvikOpKind::Invoke {
                        kind,
                        method_idx,
                        args,
                    } => {
                        let mut cargs = vec![(IrVal::Reg(IrReg(0)), IrWidth::Ptr)];
                        for &ar in args {
                            cargs.push((IrVal::Reg(dreg(ar)), IrWidth::I64));
                        }
                        let msym = hidden_pool
                            .as_ref()
                            .and_then(|p| p.method_symbol(*method_idx))
                            .unwrap_or_else(|| format!("mth_0x{:04x}", method_idx));
                        let sym = format!(
                            "jni_{}_{}",
                            kind.replace('-', "_").replace('/', "_"),
                            msym
                        );
                        cur_insts.push(IrInst::CallNative {
                            dst: Some(res_reg),
                            ret_width: IrWidth::I64,
                            callee: CallCallee::Direct(ExternalSymTarget::Unresolved {
                                name: sym,
                                helper_index: *method_idx as u32,
                            }),
                            args: cargs,
                        });
                    }
                    DalvikOpKind::Goto { target_pc } => {
                        let lbl = if valid_pcs.contains(target_pc) {
                            format!("L_dex_{:04x}", target_pc)
                        } else {
                            "L_dex_exit".into()
                        };
                        cur_insts.push(IrInst::Jump { target_label: lbl });
                    }
                    DalvikOpKind::IfCmp {
                        cond,
                        ra,
                        rb,
                        target_pc,
                    } => {
                        let (cop, swap) = match *cond {
                            "eq" => (IrCmpOp::Eq, false),
                            "ne" => (IrCmpOp::Ne, false),
                            "lt" => (IrCmpOp::Slt, false),
                            "le" => (IrCmpOp::Sle, false),
                            "gt" => (IrCmpOp::Slt, true),
                            _ => (IrCmpOp::Sle, true), // ge: rb <= ra
                        };
                        let (lhs, rhs) = if swap {
                            (IrVal::Reg(dreg(*rb)), IrVal::Reg(dreg(*ra)))
                        } else {
                            (IrVal::Reg(dreg(*ra)), IrVal::Reg(dreg(*rb)))
                        };
                        let ctmp = alloc_tmp();
                        cur_insts.push(IrInst::Cmp {
                            op: cop,
                            width: IrWidth::I32,
                            dst: ctmp,
                            lhs,
                            rhs,
                        });
                        let t_lbl = if valid_pcs.contains(target_pc) {
                            format!("L_dex_{:04x}", target_pc)
                        } else {
                            "L_dex_exit".into()
                        };
                        let f_lbl = d_insts
                            .get(di_i + 1)
                            .map(|nx| format!("L_dex_{:04x}", nx.pc_u16))
                            .unwrap_or_else(|| "L_dex_exit".into());
                        cur_insts.push(IrInst::CondJump {
                            cond: IrVal::Reg(ctmp),
                            true_label: t_lbl,
                            false_label: f_lbl,
                        });
                    }
                    DalvikOpKind::IfZero {
                        cond,
                        ra,
                        target_pc,
                    } => {
                        let (cop, swap) = match *cond {
                            "eqz" => (IrCmpOp::Eq, false),
                            "nez" => (IrCmpOp::Ne, false),
                            "ltz" => (IrCmpOp::Slt, false),
                            "lez" => (IrCmpOp::Sle, false),
                            "gtz" => (IrCmpOp::Slt, true),
                            _ => (IrCmpOp::Sle, true),
                        };
                        let (lhs, rhs) = if swap {
                            (IrVal::Imm(0), IrVal::Reg(dreg(*ra)))
                        } else {
                            (IrVal::Reg(dreg(*ra)), IrVal::Imm(0))
                        };
                        let ctmp = alloc_tmp();
                        cur_insts.push(IrInst::Cmp {
                            op: cop,
                            width: IrWidth::I32,
                            dst: ctmp,
                            lhs,
                            rhs,
                        });
                        let t_lbl = if valid_pcs.contains(target_pc) {
                            format!("L_dex_{:04x}", target_pc)
                        } else {
                            "L_dex_exit".into()
                        };
                        let f_lbl = d_insts
                            .get(di_i + 1)
                            .map(|nx| format!("L_dex_{:04x}", nx.pc_u16))
                            .unwrap_or_else(|| "L_dex_exit".into());
                        cur_insts.push(IrInst::CondJump {
                            cond: IrVal::Reg(ctmp),
                            true_label: t_lbl,
                            false_label: f_lbl,
                        });
                    }
                    DalvikOpKind::BinOp { op, dst, lhs, rhs } => {
                        let bop = match *op {
                            "add" => IrBinOp::Add,
                            "sub" => IrBinOp::Sub,
                            "mul" => IrBinOp::Mul,
                            "div" => IrBinOp::SDiv,
                            "rem" => IrBinOp::SRem,
                            "and" => IrBinOp::And,
                            "or" => IrBinOp::Or,
                            "xor" => IrBinOp::Xor,
                            "shl" => IrBinOp::Shl,
                            "shr" => IrBinOp::Asr,
                            _ => IrBinOp::Lsr,
                        };
                        cur_insts.push(IrInst::BinOp {
                            op: bop,
                            width: IrWidth::I32,
                            dst: dreg(*dst),
                            lhs: IrVal::Reg(dreg(*lhs)),
                            rhs: IrVal::Reg(dreg(*rhs)),
                        });
                    }
                    DalvikOpKind::BinOpLit { op, dst, lhs, imm } => {
                        let (bop, lval, rval) = if *op == "rsub" {
                            (IrBinOp::Sub, IrVal::Imm(*imm as i64), IrVal::Reg(dreg(*lhs)))
                        } else {
                            let b = match *op {
                                "add" => IrBinOp::Add,
                                "mul" => IrBinOp::Mul,
                                "div" => IrBinOp::SDiv,
                                "rem" => IrBinOp::SRem,
                                "and" => IrBinOp::And,
                                "or" => IrBinOp::Or,
                                "xor" => IrBinOp::Xor,
                                "shl" => IrBinOp::Shl,
                                "shr" => IrBinOp::Asr,
                                _ => IrBinOp::Lsr,
                            };
                            (b, IrVal::Reg(dreg(*lhs)), IrVal::Imm(*imm as i64))
                        };
                        cur_insts.push(IrInst::BinOp {
                            op: bop,
                            width: IrWidth::I32,
                            dst: dreg(*dst),
                            lhs: lval,
                            rhs: rval,
                        });
                    }
                    DalvikOpKind::Other => {}
                }
            }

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
                cur_insts.push(IrInst::Ret {
                    val: if ret_w == IrWidth::Void {
                        None
                    } else {
                        Some(IrVal::Imm(0))
                    },
                    width: ret_w,
                });
            }
            let bid = blocks.len();
            blocks.push(IrBlock {
                id: bid,
                label: format!("L_dex_{:04x}", cur_pc),
                bc_offset: cur_pc,
                insts: cur_insts,
            });

            if blocks.iter().any(|b| {
                b.insts.iter().any(|ins| match ins {
                    IrInst::Jump { target_label } => target_label == "L_dex_exit",
                    IrInst::CondJump {
                        true_label,
                        false_label,
                        ..
                    } => true_label == "L_dex_exit" || false_label == "L_dex_exit",
                    _ => false,
                })
            }) {
                let eid = blocks.len();
                blocks.push(IrBlock {
                    id: eid,
                    label: "L_dex_exit".into(),
                    bc_offset: rec.insns_u16.len(),
                    insts: vec![IrInst::Ret {
                        val: if ret_w == IrWidth::Void {
                            None
                        } else {
                            Some(IrVal::Imm(0))
                        },
                        width: ret_w,
                    }],
                });
            }

            ir_funcs.push(IrFunction {
                name: fn_name,
                origin_va: h.code_offset as u64,
                arg_count: jni_param_cnt,
                frame_bytes: 64,
                blocks,
            });
        }
    }

    ledger_json.push_str("]\n");
    (
        IrModule {
            module_name: format!("{}_dex_vmp_recovered", module_name),
            functions: ir_funcs,
        },
        ledger_json,
    )
}
