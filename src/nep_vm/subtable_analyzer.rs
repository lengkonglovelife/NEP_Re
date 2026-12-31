//! Composite Sub-Table Instruction Analyzer for NEP Stack-VM (`libnep.so`).
//! Resolves PC-relative jump tables embedded inside multi-way composite handlers:
//! - `op 0xfd` (`0x44aac`, 5B): 8-way `AtomicCmpXchg` (`ldaxr*` / `stlxr*`) sub-table (`0x78eac`)
//! - `op 0xfe` (`0x442f8`, 2B): 13-way `FpBoolExtCast` (`i1->fp`, `fpext`, `fptrunc`, `fneg`) sub-table (`0x78d98`)
//! - `op 0xa8` (`0x4255c`, 5B): 16-way `VmRetTyped` (`1B op + 4B ret_type_tag`) sub-table (`0x78ecc`)

use crate::ir::types::{IrCastKind, IrWidth};
use crate::nep_vm::decision_tree::ElfVaMapper;
use crate::nep_vm::handler_analyzer::OpcodeSpec;

#[derive(Debug, Clone)]
pub struct SubTableEntry {
    pub parent_opcode: u8,
    pub sub_index: usize,
    pub table_va: u64,
    pub target_va: u64,
    pub classification: String,
}

#[derive(Debug, Clone, Copy)]
pub enum FeSubCastOp {
    BoolToF32,
    BoolToF64,
    F32ToF64,
    F64ToF32,
    GenericCast(IrCastKind, IrWidth, IrWidth),
}

pub fn decode_op_fe_subindex(sub_idx: u8) -> FeSubCastOp {
    match sub_idx {
        1 => FeSubCastOp::BoolToF32,
        2 => FeSubCastOp::BoolToF64,
        3 | 4 => FeSubCastOp::F32ToF64,
        5 | 6 => FeSubCastOp::F64ToF32,
        7..=9 => FeSubCastOp::GenericCast(IrCastKind::IntToFloat, IrWidth::I32, IrWidth::F64),
        10..=12 => FeSubCastOp::GenericCast(IrCastKind::FloatToInt, IrWidth::F64, IrWidth::I64),
        _ => FeSubCastOp::GenericCast(IrCastKind::ZExt, IrWidth::I32, IrWidth::I64),
    }
}

pub fn decode_ret_type_tag_width(tag: i64) -> IrWidth {
    match tag {
        0 => IrWidth::Void,
        1 | 2 => IrWidth::I8,
        3 => IrWidth::I16,
        4 | 9 => IrWidth::I32,
        5 | 8 | 10 => IrWidth::I64,
        6 => IrWidth::F32,
        7 => IrWidth::F64,
        _ => IrWidth::I64,
    }
}

pub fn analyze_composite_subtables(raw: &[u8], specs: &[OpcodeSpec]) -> Vec<SubTableEntry> {
    let mut entries = Vec::new();
    let mapper = match ElfVaMapper::parse(raw) {
        Some(m) => m,
        None => return entries,
    };

    for spc in specs {
        if !matches!(spc.opcode, 0xa8 | 0xfd | 0xfe) {
            continue;
        }
        // Scan up to 24 instructions from `spc.handler_va` for `CMP W8, #max; B.HI ...; ADRP X9, ...; ADD X9, X9, ...`
        let mut max_idx = 0usize;
        let mut adrp_page = 0u64;
        let mut table_va = 0u64;

        for k in 0..24u64 {
            let va = spc.handler_va + k * 4;
            let ins = match mapper.read_u32_va(va) {
                Some(w) => w,
                None => break,
            };
            if (ins & 0x7FC0_001F) == 0x7100_001F {
                max_idx = ((ins >> 10) & 0xFFF) as usize;
            } else if (ins & 0x9F00_0000) == 0x9000_0000 {
                let immlo = ((ins >> 29) & 3) as i64;
                let immhi = ((ins >> 5) & 0x7FFFF) as i64;
                let mut pg = (immhi << 2) | immlo;
                if (pg & (1 << 20)) != 0 {
                    pg -= 1 << 21;
                }
                adrp_page = ((va & !0xFFF) as i64 + (pg << 12)) as u64;
            } else if (ins & 0xFFC0_0000) == 0x9100_0000 && adrp_page != 0 {
                let imm12 = ((ins >> 10) & 0xFFF) as u64;
                table_va = adrp_page + imm12;
            } else if (ins & 0xFFFF_FC1F) == 0xD61F_0000 && table_va != 0 {
                break;
            }
        }

        if table_va == 0 || max_idx > 32 {
            continue;
        }

        for idx in 0..=max_idx {
            if let Some(rel_u32) = mapper.read_u32_va(table_va + (idx as u64) * 4) {
                let rel = rel_u32 as i32 as i64;
                let target_va = ((table_va as i64) + rel) as u64;
                // Inspect first 8 instructions of target to classify sub-handler
                let mut has_ldaxr = false;
                let mut has_fcsel = false;
                let mut has_fcvt = false;
                for m in 0..8u64 {
                    if let Some(tw) = mapper.read_u32_va(target_va + m * 4) {
                        if (tw & 0x3F7F_FC00) == 0x085F_FC00 {
                            has_ldaxr = true;
                        }
                        if (tw & 0xFF20_0C00) == 0x1E20_0C00 {
                            has_fcsel = true;
                        }
                        if (tw & 0x7F3E_0000) == 0x1E22_0000 || (tw & 0xFF3E_FC00) == 0x1E22_4000 {
                            has_fcvt = true;
                        }
                    }
                }
                let cls = match spc.opcode {
                    0xa8 => format!("VmRetTypeTag_{}", idx + 1),
                    0xfd => {
                        if has_ldaxr {
                            format!("AtomicCmpXchg_case{}", idx)
                        } else {
                            format!("AtomicNop_case{}", idx)
                        }
                    }
                    0xfe => {
                        if has_fcsel {
                            format!("BoolToFloat_case{}", idx)
                        } else if has_fcvt {
                            format!("FloatConvert_case{}", idx)
                        } else {
                            format!("CastExt_case{}", idx)
                        }
                    }
                    _ => format!("SubCase_{}", idx),
                };
                entries.push(SubTableEntry {
                    parent_opcode: spc.opcode,
                    sub_index: idx,
                    table_va,
                    target_va,
                    classification: cls,
                });
            }
        }
    }

    entries
}
