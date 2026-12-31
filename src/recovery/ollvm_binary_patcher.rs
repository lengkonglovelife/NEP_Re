//! In-place Binary Patcher for OLLVM Control-Flow Flattening (CFF) & Bogus Control Flow (BCF).
//! Rewires flattened state-machine transitions directly to their resolved successor basic blocks:
//! - Unconditional `movk wState; b #dispatcher` -> patches `b #dispatcher` into `b #resolved_target_va`
//! - Conditional `csel wState, wT, wF, cond; b #dispatcher` -> patches into `b.<cond> #true_va; b #false_va`
//! - BCF opaque predicates reading zero-initialized `.bss` globals `x.N` / `y.N` (`cmp wVal, #0xa; b.lt #dead`)
//!   are identified and their unreachable bogus branches neutralized with `NOP`s (`0xD503_201F`).

use crate::recovery::ollvm_cff_recover::OllvmCffReport;
use crate::util::binary_io::{r_u16, r_u32, r_u64, w_u32};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct OllvmBinaryPatchReport {
    pub patched_elf: Vec<u8>,
    pub cff_uncond_rewired: usize,
    pub cff_cond_rewired: usize,
    pub bcf_bogus_branches_nopped: usize,
}

pub fn patch_ollvm_cff_and_bcf_in_place(
    raw: &[u8],
    cff: Option<&OllvmCffReport>,
) -> Option<OllvmBinaryPatchReport> {
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || r_u16(raw, 18) != Some(183) {
        return None;
    }
    let e_phoff = r_u64(raw, 32)? as usize;
    let e_shoff = r_u64(raw, 40).unwrap_or(0) as usize;
    let phent = r_u16(raw, 54)? as usize;
    let phnum = r_u16(raw, 56)? as usize;
    let shent = r_u16(raw, 58).unwrap_or(0) as usize;
    let shnum = r_u16(raw, 60).unwrap_or(0) as usize;

    let mut exec_loads = Vec::new();
    for i in 0..phnum {
        let off = e_phoff + i * phent;
        if off + phent <= raw.len()
            && r_u32(raw, off) == Some(1)
            && (r_u32(raw, off + 4).unwrap_or(0) & 1) != 0
        {
            exec_loads.push((
                r_u64(raw, off + 8)?,
                r_u64(raw, off + 16)?,
                r_u64(raw, off + 32)?,
            ));
        }
    }

    let exec_va_to_off = |va: u64| -> Option<usize> {
        for &(po, pv, pfs) in &exec_loads {
            if va >= pv && va + 4 <= pv + pfs {
                let fo = (po + (va - pv)) as usize;
                if fo + 4 <= raw.len() {
                    return Some(fo);
                }
            }
        }
        None
    };

    let mut out = raw.to_vec();
    let mut cff_uncond_rewired = 0usize;
    let mut cff_cond_rewired = 0usize;

    // 1. Rewire resolved CFF state transitions directly to successor basic blocks
    if let Some(rep) = cff {
        for tr in &rep.transitions {
            if tr.branch_insn_va == 0 {
                continue;
            }
            if tr.true_state == tr.false_state {
                // Unconditional state transition: replace `b #dispatcher` at `branch_insn_va` with `b #target_va`
                if let (Some(tgt_va), Some(br_off)) =
                    (tr.resolved_true_va, exec_va_to_off(tr.branch_insn_va))
                {
                    let delta = ((tgt_va as i64) - (tr.branch_insn_va as i64)) / 4;
                    if (-0x0200_0000..0x0200_0000).contains(&delta) {
                        let new_b = 0x1400_0000u32 | ((delta as u32) & 0x03FF_FFFF);
                        w_u32(&mut out, br_off, new_b);
                        cff_uncond_rewired += 1;
                    }
                }
            } else if tr.branch_insn_va == tr.csel_va + 4 {
                // Adjacent `csel wS, wT, wF, cond; b #dispatcher` (2 instruction slots, no stack state spill):
                // Safely replace `[csel_va]` with `b.<cond> #true_va` and `[csel_va+4]` with `b #false_va`!
                if let (Some(t_va), Some(f_va), Some(c_off)) = (
                    tr.resolved_true_va,
                    tr.resolved_false_va,
                    exec_va_to_off(tr.csel_va),
                ) {
                    let d_true = ((t_va as i64) - (tr.csel_va as i64)) / 4;
                    let d_false = ((f_va as i64) - (tr.branch_insn_va as i64)) / 4;
                    if (-0x4_0000..0x4_0000).contains(&d_true)
                        && (-0x0200_0000..0x0200_0000).contains(&d_false)
                    {
                        let b_cond = 0x5400_0000u32
                            | (((d_true as u32) & 0x7FFFF) << 5)
                            | (tr.cond_code & 0xF);
                        let b_uncond = 0x1400_0000u32 | ((d_false as u32) & 0x03FF_FFFF);
                        w_u32(&mut out, c_off, b_cond);
                        w_u32(&mut out, c_off + 4, b_uncond);
                        cff_cond_rewired += 1;
                    }
                }
            }
        }
    }

    // 2. Collect `x.N` / `y.N` BCF `.bss` global VAs and neutralize classic `y.N < 10` (`cmp wR, #0xa; b.ge #bogus`)
    let mut bcf_globals: HashSet<u64> = HashSet::new();
    for i in 0..shnum {
        let soff = e_shoff + i * shent;
        if soff + shent > raw.len() {
            break;
        }
        if r_u32(raw, soff + 4) == Some(11) {
            let sym_off = r_u64(raw, soff + 24).unwrap_or(0) as usize;
            let sym_sz = r_u64(raw, soff + 32).unwrap_or(0) as usize;
            let link = r_u32(raw, soff + 40).unwrap_or(0) as usize;
            if link < shnum {
                let sh_str = e_shoff + link * shent;
                let str_off = r_u64(raw, sh_str + 24).unwrap_or(0) as usize;
                let str_sz = r_u64(raw, sh_str + 32).unwrap_or(0) as usize;
                if str_off + str_sz <= raw.len() {
                    let dynstr = &raw[str_off..str_off + str_sz];
                    for k in 1..(sym_sz / 24) {
                        let sp = sym_off + k * 24;
                        if sp + 24 > raw.len() {
                            break;
                        }
                        let st_name = r_u32(raw, sp).unwrap_or(0) as usize;
                        let st_val = r_u64(raw, sp + 8).unwrap_or(0);
                        if st_val > 0 && st_name < dynstr.len() {
                            let rem = &dynstr[st_name..];
                            let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
                            let nm = &rem[..nul];
                            if nm.len() >= 3
                                && (nm[0] == b'x' || nm[0] == b'y')
                                && nm[1] == b'.'
                                && nm[2].is_ascii_digit()
                            {
                                bcf_globals.insert(st_val);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut bcf_bogus_branches_nopped = 0usize;
    if !bcf_globals.is_empty() {
        for &(po, pv, pfs) in &exec_loads {
            let start = po as usize;
            let end = start.saturating_add(pfs as usize).min(out.len());
            let mut adrp_pg = [0u64; 32];
            let mut reg_is_bcf_zero = [false; 32];
            let mut p = start;
            while p + 8 <= end {
                let ins = r_u32(&out, p).unwrap_or(0);
                let va = pv + ((p - start) as u64);
                if (ins & 0x9F00_0000) == 0x9000_0000 {
                    let rd = (ins & 0x1F) as usize;
                    let immlo = ((ins >> 29) & 3) as i64;
                    let immhi = ((ins >> 5) & 0x7FFFF) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if (imm & (1 << 20)) != 0 {
                        imm -= 1 << 21;
                    }
                    adrp_pg[rd] = ((va & !0xFFF) as i64 + (imm << 12)) as u64;
                    reg_is_bcf_zero[rd] = false;
                } else if (ins & 0xFFC0_0000) == 0xB940_0000 {
                    // LDR Wt, [Xn, #imm12*4]
                    let rt = (ins & 0x1F) as usize;
                    let rn = ((ins >> 5) & 0x1F) as usize;
                    let off = ((ins >> 10) & 0xFFF) as u64 * 4;
                    let gva = adrp_pg[rn].wrapping_add(off);
                    reg_is_bcf_zero[rt] = bcf_globals.contains(&gva);
                } else if (ins & 0xFFC0_001F) == 0x7100_001F {
                    // CMP Wn, #imm12 (`SUBS WZR, Wn, #imm12`)
                    let rn = ((ins >> 5) & 0x1F) as usize;
                    let imm12 = (ins >> 10) & 0xFFF;
                    if reg_is_bcf_zero[rn] && imm12 == 10 {
                        let nxt = r_u32(&out, p + 4).unwrap_or(0);
                        // Since `y.N == 0`, `y.N >= 10` (`b.ge` cond=0xA or `b.gt` cond=0xC) is NEVER taken -> NOP it!
                        if (nxt & 0xFF00_001F) == 0x5400_000A || (nxt & 0xFF00_001F) == 0x5400_000C
                        {
                            w_u32(&mut out, p + 4, 0xD503_201F);
                            bcf_bogus_branches_nopped += 1;
                        }
                    }
                }
                p += 4;
            }
        }
    }

    if cff_uncond_rewired == 0 && cff_cond_rewired == 0 && bcf_bogus_branches_nopped == 0 {
        return None;
    }

    Some(OllvmBinaryPatchReport {
        patched_elf: out,
        cff_uncond_rewired,
        cff_cond_rewired,
        bcf_bogus_branches_nopped,
    })
}
