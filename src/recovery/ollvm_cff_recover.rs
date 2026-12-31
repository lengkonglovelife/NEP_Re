//! OLLVM Control-Flow Flattening (CFF) Recovery Analyzer.
//! Extracts both conditional (`csel wState, wTrue, wFalse, cond; ...; b #disp`) and unconditional
//! (`movz+movk wState; b #disp`) 32-bit state transitions, mapping state constants to target basic
//! blocks inside the binary's switch tree for both C pseudocode emission and in-place binary patching.

use crate::util::binary_io::{r_u16, r_u32, r_u64};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct CffTransition {
    pub csel_va: u64,
    pub branch_insn_va: u64,
    pub dispatcher_va: u64,
    pub cond_code: u32,
    pub cond_name: &'static str,
    pub true_state: u32,
    pub false_state: u32,
    pub resolved_true_va: Option<u64>,
    pub resolved_false_va: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct OllvmCffReport {
    pub transitions: Vec<CffTransition>,
    pub state_table_entries: usize,
    pub resolved_edges_count: usize,
}

fn cond_code_str(cond: u32) -> &'static str {
    match cond & 0xF {
        0x0 => "eq",
        0x1 => "ne",
        0x2 => "hs",
        0x3 => "lo",
        0x4 => "mi",
        0x5 => "pl",
        0x6 => "vs",
        0x7 => "vc",
        0x8 => "hi",
        0x9 => "ls",
        0xA => "ge",
        0xB => "lt",
        0xC => "gt",
        0xD => "le",
        _ => "al",
    }
}

pub fn analyze_ollvm_cff(raw: &[u8]) -> Option<OllvmCffReport> {
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || r_u16(raw, 18) != Some(183) {
        return None;
    }
    let e_phoff = r_u64(raw, 32)? as usize;
    let e_phentsize = r_u16(raw, 54)? as usize;
    let e_phnum = r_u16(raw, 56)? as usize;

    let mut exec_segs = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + e_phentsize > raw.len() {
            break;
        }
        if r_u32(raw, off) == Some(1) && (r_u32(raw, off + 4).unwrap_or(0) & 1) != 0 {
            exec_segs.push((
                r_u64(raw, off + 8).unwrap_or(0) as usize,
                r_u64(raw, off + 16).unwrap_or(0),
                r_u64(raw, off + 32).unwrap_or(0) as usize,
            ));
        }
    }

    let mut state_to_target: HashMap<u32, u64> = HashMap::new();
    let mut transitions: Vec<CffTransition> = Vec::new();

    for &(poff, pva, pfsz) in &exec_segs {
        let end = poff.saturating_add(pfsz).min(raw.len());
        let code = match raw.get(poff..end) {
            Some(s) if s.len() >= 32 => s,
            _ => continue,
        };
        let n = code.len() / 4;
        let mut reg_const = [0u32; 32];
        let mut reg_has_hi = [false; 32];

        for idx in 0..n {
            let ins = u32::from_le_bytes([
                code[idx * 4],
                code[idx * 4 + 1],
                code[idx * 4 + 2],
                code[idx * 4 + 3],
            ]);
            let va = pva + (idx * 4) as u64;

            if (ins & 0xFFE0_0000) == 0x5280_0000 {
                let rd = (ins & 0x1F) as usize;
                reg_const[rd] = (ins >> 5) & 0xFFFF;
                reg_has_hi[rd] = false;
                continue;
            }
            if (ins & 0xFFE0_0000) == 0x72A0_0000 {
                let rd = (ins & 0x1F) as usize;
                let hi = (ins >> 5) & 0xFFFF;
                reg_const[rd] = (reg_const[rd] & 0xFFFF) | (hi << 16);
                reg_has_hi[rd] = true;
                // Check immediate unconditional flattened jump: `movk wS, #hi, lsl #16; b #disp`
                if idx + 1 < n {
                    let f_ins = u32::from_le_bytes([
                        code[(idx + 1) * 4],
                        code[(idx + 1) * 4 + 1],
                        code[(idx + 1) * 4 + 2],
                        code[(idx + 1) * 4 + 3],
                    ]);
                    if (f_ins & 0xFC00_0000) == 0x1400_0000 {
                        let mut imm26 = (f_ins & 0x03FF_FFFF) as i64;
                        if (imm26 & 0x0200_0000) != 0 {
                            imm26 -= 0x0400_0000;
                        }
                        if imm26 < 0 {
                            // Backward jump to loop header dispatcher!
                            let disp_va = ((va + 4) as i64 + imm26 * 4) as u64;
                            let st = reg_const[rd];
                            transitions.push(CffTransition {
                                csel_va: va,
                                branch_insn_va: va + 4,
                                dispatcher_va: disp_va,
                                cond_code: 0xE, // AL (unconditional)
                                cond_name: "al",
                                true_state: st,
                                false_state: st,
                                resolved_true_va: None,
                                resolved_false_va: None,
                            });
                        }
                    }
                }
                continue;
            }

            // Dispatcher compare: `CMP Ws, Wk` followed by `B.EQ #tgt`
            if (ins & 0xFFE0_FC1F) == 0x6B00_001F && idx + 1 < n {
                let rm = ((ins >> 16) & 0x1F) as usize;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let cval = if reg_has_hi[rm] {
                    Some(reg_const[rm])
                } else if reg_has_hi[rn] {
                    Some(reg_const[rn])
                } else {
                    None
                };
                if let Some(st_id) = cval {
                    let n_ins = u32::from_le_bytes([
                        code[(idx + 1) * 4],
                        code[(idx + 1) * 4 + 1],
                        code[(idx + 1) * 4 + 2],
                        code[(idx + 1) * 4 + 3],
                    ]);
                    if (n_ins & 0xFF00_001F) == 0x5400_0000 {
                        let mut imm19 = ((n_ins >> 5) & 0x7FFFF) as i64;
                        if (imm19 & 0x40000) != 0 {
                            imm19 -= 0x80000;
                        }
                        let tgt = ((va + 4) as i64 + imm19 * 4) as u64;
                        state_to_target.insert(st_id, tgt);
                    }
                }
            }

            // Flattened conditional transition: `CSEL Wd, Wn, Wm, cond`
            if (ins & 0xFFE0_0C00) == 0x1A80_0000 {
                let rm = ((ins >> 16) & 0x1F) as usize;
                let cond = (ins >> 12) & 0xF;
                let rn = ((ins >> 5) & 0x1F) as usize;
                if reg_has_hi[rn] && reg_has_hi[rm] {
                    let mut disp_va = 0u64;
                    let mut br_va = 0u64;
                    for fwd in 1..=3 {
                        if idx + fwd < n {
                            let f_ins = u32::from_le_bytes([
                                code[(idx + fwd) * 4],
                                code[(idx + fwd) * 4 + 1],
                                code[(idx + fwd) * 4 + 2],
                                code[(idx + fwd) * 4 + 3],
                            ]);
                            if (f_ins & 0xFC00_0000) == 0x1400_0000 {
                                let mut imm26 = (f_ins & 0x03FF_FFFF) as i64;
                                if (imm26 & 0x0200_0000) != 0 {
                                    imm26 -= 0x0400_0000;
                                }
                                br_va = va + (fwd as u64) * 4;
                                disp_va = (br_va as i64 + imm26 * 4) as u64;
                                break;
                            }
                        }
                    }
                    transitions.push(CffTransition {
                        csel_va: va,
                        branch_insn_va: br_va,
                        dispatcher_va: disp_va,
                        cond_code: cond,
                        cond_name: cond_code_str(cond),
                        true_state: reg_const[rn],
                        false_state: reg_const[rm],
                        resolved_true_va: None,
                        resolved_false_va: None,
                    });
                    reg_has_hi[rn] = false;
                    reg_has_hi[rm] = false;
                }
            }
        }
    }

    if transitions.is_empty() {
        return None;
    }

    let mut resolved_edges_count = 0usize;
    for tr in &mut transitions {
        tr.resolved_true_va = state_to_target.get(&tr.true_state).copied();
        tr.resolved_false_va = state_to_target.get(&tr.false_state).copied();
        if tr.resolved_true_va.is_some() {
            resolved_edges_count += 1;
        }
        if tr.true_state != tr.false_state && tr.resolved_false_va.is_some() {
            resolved_edges_count += 1;
        }
    }

    Some(OllvmCffReport {
        transitions,
        state_table_entries: state_to_target.len(),
        resolved_edges_count,
    })
}
