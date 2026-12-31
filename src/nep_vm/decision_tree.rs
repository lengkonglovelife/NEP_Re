//! NEP Native Stack-VM Encrypted Decision Tree Resolver (`libnep.so`).
//! Locates the encrypted jump table (`0x95100`) and decryption key (`*(u64*)0x962e8 = 0x545e3a`),
//! then statically evaluates the 8-level binary search tree at `vm_step` (`0x419d8`) to resolve
//! every 8-bit opcode (`0x00..=0xFF`) to its exact AArch64 leaf handler virtual address.

use crate::util::binary_io::{r_u16, r_u32, r_u64};

#[derive(Debug, Clone)]
pub struct NepDecisionTreeMap {
    pub vm_step_va: u64,
    pub vm_loop_va: u64,
    pub vm_invoke_va: u64,
    pub table_va: u64,
    pub decrypt_key: u64,
    pub opcode_handlers: [u64; 256],
    pub unique_handler_count: usize,
}

pub struct ElfVaMapper<'a> {
    pub raw: &'a [u8],
    pub loads: Vec<(u64, u64, u64)>, // (file_off, vaddr, filesz)
}

impl<'a> ElfVaMapper<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 {
            return None;
        }
        let phoff = r_u64(raw, 32)? as usize;
        let phent = r_u16(raw, 54)? as usize;
        let phnum = r_u16(raw, 56)? as usize;
        let mut loads = Vec::new();
        for i in 0..phnum {
            let off = phoff + i * phent;
            if off + phent > raw.len() {
                break;
            }
            if r_u32(raw, off) == Some(1) {
                loads.push((
                    r_u64(raw, off + 8)?,
                    r_u64(raw, off + 16)?,
                    r_u64(raw, off + 32)?,
                ));
            }
        }
        Some(Self { raw, loads })
    }

    pub fn va_to_off(&self, va: u64) -> Option<usize> {
        for &(po, pv, pfs) in &self.loads {
            if va >= pv && va < pv + pfs {
                let fo = (po + (va - pv)) as usize;
                if fo < self.raw.len() {
                    return Some(fo);
                }
            }
        }
        None
    }

    pub fn read_u32_va(&self, va: u64) -> Option<u32> {
        r_u32(self.raw, self.va_to_off(va)?)
    }

    pub fn read_u64_va(&self, va: u64) -> Option<u64> {
        r_u64(self.raw, self.va_to_off(va)?)
    }
}

fn decode_orr_wzr_bitmask32(ins: u32) -> Option<u32> {
    // `ORR Wd, WZR, #imm` -> sf=0, opc=01, N=0: (ins & 0xFFC0_03E0) == 0x3200_03E0
    if (ins & 0xFFC0_03E0) != 0x3200_03E0 {
        return None;
    }
    let immr = (ins >> 16) & 0x3F;
    let imms = (ins >> 10) & 0x3F;
    let not_imms = (!imms) & 0x3F;
    if not_imms == 0 {
        return None;
    }
    let len = 31 - not_imms.leading_zeros();
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let welem = if esize == 32 {
        u32::MAX >> (31 - s)
    } else {
        (1u32 << (s + 1)) - 1
    };
    let r_mod = r % esize;
    let rotated = if r_mod == 0 {
        welem
    } else if esize == 32 {
        welem.rotate_right(r_mod)
    } else {
        let mask = (1u32 << esize) - 1;
        ((welem >> r_mod) | (welem << (esize - r_mod))) & mask
    };
    let mut rep = 0u32;
    let mut pos = 0;
    while pos < 32 {
        rep |= rotated << pos;
        pos += esize;
    }
    Some(rep)
}

/// Evaluates AArch64 `CINC` condition (which increments when the *inverted* encoded cond holds!).
/// Note: In AArch64 machine code, `CINC Xd, Xn, cond` is an alias for `CSINC Xd, Xn, Xn, invert(cond)`.
/// Thus `imm4` in `CSINC` has bit 0 inverted relative to the assembly mnemonic `cond`!
fn eval_csinc_inc_condition(op: u32, imm: u32, csinc_cond_bits: u32) -> bool {
    // `CINC Rd, Rn, <mnemonic_cond>` encodes `cond = invert(mnemonic_cond)` in bits [15:12],
    // and increments when `!eval(encoded_cond)` == `eval(mnemonic_cond)`!
    let mnemonic_cond = csinc_cond_bits ^ 1;
    match mnemonic_cond & 0xF {
        0x0 => op == imm,                        // eq
        0x1 => op != imm,                        // ne
        0x2 => op >= imm,                        // hs / cs (unsigned >=)
        0x3 => op < imm,                         // lo / cc (unsigned <)
        0x8 => op > imm,                         // hi (unsigned >)
        0x9 => op <= imm,                        // ls (unsigned <=)
        0xA => (op as i32) >= (imm as i32),      // ge
        0xB => (op as i32) < (imm as i32),       // lt
        0xC => (op as i32) > (imm as i32),       // gt
        0xD => (op as i32) <= (imm as i32),      // le
        _ => false,
    }
}

pub fn resolve_nep_vm_decision_tree(raw: &[u8]) -> Option<NepDecisionTreeMap> {
    let mapper = ElfVaMapper::parse(raw)?;
    let &(p0_off, p0_va, p0_fsz) = mapper.loads.first()?;
    let code = raw.get(p0_off as usize..(p0_off + p0_fsz).min(raw.len() as u64) as usize)?;
    let n_ins = code.len() / 4;

    // Locate `vm_step` dispatcher root by signature:
    // `ldrb w10, [x11]` (0x3940016A) followed by `sxtb w8, w10` (0x13001D48)
    let mut root_idx = None;
    for i in 0..n_ins.saturating_sub(16) {
        let w0 = r_u32(code, i * 4)?;
        let w1 = r_u32(code, (i + 1) * 4)?;
        if w0 == 0x3940_016A && w1 == 0x1300_1D48 {
            root_idx = Some(i);
            break;
        }
    }
    let r_idx = root_idx?;

    // Scan backward up to 20 instructions for function prologue `sub sp, sp, #0x80`
    let mut vm_step_va = p0_va + (r_idx * 4) as u64;
    for back in 1..=20 {
        if r_idx >= back {
            let w = r_u32(code, (r_idx - back) * 4).unwrap_or(0);
            if (w & 0xFF80_03FF) == 0xD100_03FF {
                vm_step_va = p0_va + ((r_idx - back) * 4) as u64;
                break;
            }
        }
    }

    // Extract `table_va` (ADRP X9 + ADD X9) and `key_va` (ADRP X13 + LDR X8, [X13, #off]) from root block
    let mut adrp_pages = [0u64; 32];
    let mut table_va = 0u64;
    let mut key_va = 0u64;
    let mut root_base_idx = 9u32;

    for k in r_idx..(r_idx + 14).min(n_ins) {
        let ins = r_u32(code, k * 4)?;
        let va = p0_va + (k * 4) as u64;
        if (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
            break; // Stop right at root `br x8` before entering adjacent `tbl[9]` node!
        }
        if (ins & 0x9F00_0000) == 0x9000_0000 {
            let rd = (ins & 0x1F) as usize;
            let immlo = ((ins >> 29) & 3) as i64;
            let immhi = ((ins >> 5) & 0x7FFFF) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            adrp_pages[rd] = ((va & !0xFFF) as i64 + (imm << 12)) as u64;
        } else if (ins & 0xFFC0_0000) == 0x9100_0000 {
            let rd = (ins & 0x1F) as usize;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let imm12 = ((ins >> 10) & 0xFFF) as u64;
            if rd == 9 {
                table_va = adrp_pages[rn] + imm12;
            }
        } else if (ins & 0xFFC0_0000) == 0xF940_0000 {
            let rn = ((ins >> 5) & 0x1F) as usize;
            let imm12 = ((ins >> 10) & 0xFFF) as u64 * 8;
            if rn == 13 && adrp_pages[rn] != 0 {
                key_va = adrp_pages[rn] + imm12;
            }
        } else if (ins & 0xFFE0_0000) == 0x5280_0000 {
            root_base_idx = (ins >> 5) & 0xFFFF;
        }
    }

    if table_va == 0 || key_va == 0 {
        return None;
    }
    let decrypt_key = mapper.read_u64_va(key_va)?;

    let read_target = |idx: u32| -> Option<u64> {
        let enc = mapper.read_u64_va(table_va + (idx as u64) * 8)?;
        Some(enc.wrapping_sub(decrypt_key))
    };

    let mut opcode_handlers = [0u64; 256];
    let mut uniq = std::collections::HashSet::new();

    for op in 0..256u32 {
        let s8 = (op as u8) as i8;
        let start_idx = if s8 < 0 {
            root_base_idx + 1
        } else {
            root_base_idx
        };
        let mut cur_va = read_target(start_idx)?;

        for _depth in 0..12 {
            // Check tree node signature at cur_va:
            // [0] `cmp w10, #imm12` -> `SUBS WZR, W10, #imm12` (0x7100015F mask 0xFFC003FF)
            // [1] `movz wR, #base_idx` -> (0x52800000 mask 0xFFE00000)
            // [2] `csinc xR, xR, xR, cond` -> (0x9A800400 mask 0xFFE00C00)
            let i0 = match mapper.read_u32_va(cur_va) {
                Some(w) => w,
                None => break,
            };
            let i1 = mapper.read_u32_va(cur_va + 4).unwrap_or(0);
            let i2 = mapper.read_u32_va(cur_va + 8).unwrap_or(0);

            let i1_imm = if (i1 & 0xFFE0_0000) == 0x5280_0000 {
                Some((i1 >> 5) & 0xFFFF)
            } else {
                decode_orr_wzr_bitmask32(i1)
            };

            if (i0 & 0xFFC0_03FF) == 0x7100_015F
                && i1_imm.is_some()
                && (i2 & 0x7FE0_0C00) == 0x1A80_0400
            {
                let cmp_imm = (i0 >> 10) & 0xFFF;
                let base_idx = i1_imm.unwrap_or(0);
                let csinc_cond = (i2 >> 12) & 0xF;
                let inc = eval_csinc_inc_condition(op, cmp_imm, csinc_cond);
                let next_idx = base_idx + if inc { 1 } else { 0 };
                if let Some(nva) = read_target(next_idx) {
                    cur_va = nva;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        opcode_handlers[op as usize] = cur_va;
        uniq.insert(cur_va);
    }

    // Locate `vm_loop` (small wrapper calling `bl vm_step` while `[x19, #0x20] != 0`)
    // and `vm_invoke` (outer wrapper calling `bl vm_loop`)
    let mut vm_loop_va = 0u64;
    for i in 0..n_ins {
        let ins = r_u32(code, i * 4).unwrap_or(0);
        if (ins & 0xFC00_0000) == 0x9400_0000 {
            let va = p0_va + (i * 4) as u64;
            let mut imm = (ins & 0x03FF_FFFF) as i64;
            if (imm & 0x0200_0000) != 0 {
                imm -= 0x0400_0000;
            }
            if ((va as i64 + imm * 4) as u64) == vm_step_va && i >= 6 {
                // Check short loop wrapper (`str x19, [sp, #-0x20]!`)
                for back in 1..=8 {
                    let pw = r_u32(code, (i - back) * 4).unwrap_or(0);
                    if pw == 0xF81E_0FF3 {
                        vm_loop_va = p0_va + ((i - back) * 4) as u64;
                        break;
                    }
                }
            }
        }
    }

    let mut vm_invoke_va = 0u64;
    if vm_loop_va > 0 {
        for i in 0..n_ins {
            let ins = r_u32(code, i * 4).unwrap_or(0);
            if (ins & 0xFC00_0000) == 0x9400_0000 {
                let va = p0_va + (i * 4) as u64;
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                if ((va as i64 + imm * 4) as u64) == vm_loop_va {
                    // Walk backwards to `sub sp, sp, #0x100` (0xD10403FF) or large stack frame prologue
                    for back in 1..=48 {
                        if i >= back {
                            let pw = r_u32(code, (i - back) * 4).unwrap_or(0);
                            if pw == 0xD104_03FF
                                || ((pw & 0xFFC0_03FF) == 0xD100_03FF
                                    && ((pw >> 10) & 0xFFF) >= 0x80)
                            {
                                vm_invoke_va = p0_va + ((i - back) * 4) as u64;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Some(NepDecisionTreeMap {
        vm_step_va,
        vm_loop_va,
        vm_invoke_va,
        table_va,
        decrypt_key,
        opcode_handlers,
        unique_handler_count: uniq.len(),
    })
}
