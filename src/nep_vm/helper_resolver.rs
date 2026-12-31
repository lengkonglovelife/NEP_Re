//! NEP Stack-VM External & Internal Helper Table De-obfuscator (`0x452b8` `meta_id` Cipher).
//! Resolves every entry in a VM function's helper table (`0x937e0` [22] / `0x93890` [31])
//! using `.rela.dyn` + `.rela.plt` and the authentic runtime de-obfuscation formula:
//!   `mask = (((meta_id.wrapping_mul(idx + 2)) ^ meta_id) & 0x00FF_FFFE) as u64`
//!   `real_va = relocated_table_entry.wrapping_sub(mask)`
//! Mapping `R_AARCH64_ABS64` imports directly to their `.plt` jump slots (`strcpy`, `fopen`,
//! `fclose`, `fgets`, `sscanf`, `memset`) and `R_AARCH64_RELATIVE` entries to internal `.rodata`/`.data` VAs!

use crate::ir::types::ExternalSymTarget;
use crate::nep_vm::decision_tree::ElfVaMapper;
use crate::util::binary_io::{r_u32, r_u64};
use std::collections::HashMap;

#[inline]
pub fn compute_nep_helper_mask(meta_id: u32, idx: u32) -> u64 {
    let prod = meta_id.wrapping_mul(idx.wrapping_add(2));
    ((prod ^ meta_id) & 0x00FF_FFFE) as u64
}

pub fn resolve_vm_helper_table(
    raw: &[u8],
    helper_table_va: u64,
    helper_count: u32,
    meta_id: u32,
) -> Vec<ExternalSymTarget> {
    let mapper = match ElfVaMapper::parse(raw) {
        Some(m) => m,
        None => return Vec::new(),
    };

    // Parse PT_DYNAMIC to locate `.rela.dyn`, `.rela.plt`, `.dynsym`, `.dynstr`
    let phoff = r_u64(raw, 32).unwrap_or(0) as usize;
    let phent = crate::util::binary_io::r_u16(raw, 54).unwrap_or(0) as usize;
    let phnum = crate::util::binary_io::r_u16(raw, 56).unwrap_or(0) as usize;

    let mut dyn_range = None;
    for i in 0..phnum {
        let off = phoff + i * phent;
        if off + phent <= raw.len() && r_u32(raw, off) == Some(2) {
            dyn_range = Some((
                r_u64(raw, off + 8).unwrap_or(0) as usize,
                r_u64(raw, off + 32).unwrap_or(0) as usize,
            ));
        }
    }

    let mut dt_pltrelsz = 0u64;
    let mut dt_strtab = 0u64;
    let mut dt_symtab = 0u64;
    let mut dt_rela = 0u64;
    let mut dt_relasz = 0u64;
    let mut dt_strsz = 0u64;
    let mut dt_jmprel = 0u64;

    if let Some((doff, dsz)) = dyn_range {
        let mut p = doff;
        let end = doff.saturating_add(dsz).min(raw.len());
        while p + 16 <= end {
            let tg = r_u64(raw, p).unwrap_or(0);
            let vl = r_u64(raw, p + 8).unwrap_or(0);
            if tg == 0 {
                break;
            }
            match tg {
                2 => dt_pltrelsz = vl,
                5 => dt_strtab = vl,
                6 => dt_symtab = vl,
                7 => dt_rela = vl,
                8 => dt_relasz = vl,
                10 => dt_strsz = vl,
                23 => dt_jmprel = vl,
                _ => {}
            }
            p += 16;
        }
    }

    let symtab_off = mapper.va_to_off(dt_symtab).unwrap_or(0);
    let strtab_off = mapper.va_to_off(dt_strtab).unwrap_or(0);
    let strtab_end = strtab_off.saturating_add(dt_strsz as usize).min(raw.len());

    let read_sym_name = |sym_idx: usize| -> String {
        if sym_idx == 0 || symtab_off == 0 || strtab_off == 0 {
            return String::new();
        }
        let sp = symtab_off + sym_idx * 24;
        if sp + 24 > raw.len() {
            return String::new();
        }
        let st_n = r_u32(raw, sp).unwrap_or(0) as usize;
        if strtab_off + st_n >= strtab_end {
            return String::new();
        }
        let rem = &raw[strtab_off + st_n..strtab_end];
        let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
        String::from_utf8_lossy(&rem[..nul]).into_owned()
    };

    // Map imported symbol name -> `.plt` jump slot VA!
    let mut plt_by_name: HashMap<String, u64> = HashMap::new();
    if dt_jmprel > 0 && dt_pltrelsz > 0 {
        if let Some(joff) = mapper.va_to_off(dt_jmprel) {
            let plt_base_va = (dt_jmprel + dt_pltrelsz + 15) & !15;
            let slots = (dt_pltrelsz / 24) as usize;
            for s in 0..slots {
                let rp = joff + s * 24;
                if rp + 24 > raw.len() {
                    break;
                }
                let r_info = r_u64(raw, rp + 8).unwrap_or(0);
                let nm = read_sym_name((r_info >> 32) as usize);
                if !nm.is_empty() {
                    plt_by_name.insert(nm, plt_base_va + 32 + (s as u64) * 16);
                }
            }
        }
    }

    // Index `.rela.dyn` by `r_offset` VA -> `(r_type, sym_name, r_addend)`
    let mut rela_map: HashMap<u64, (u32, String, u64)> = HashMap::new();
    if dt_rela > 0 && dt_relasz > 0 {
        if let Some(roff) = mapper.va_to_off(dt_rela) {
            let cnt = (dt_relasz / 24) as usize;
            for i in 0..cnt {
                let rp = roff + i * 24;
                if rp + 24 > raw.len() {
                    break;
                }
                let r_off = r_u64(raw, rp).unwrap_or(0);
                let r_info = r_u64(raw, rp + 8).unwrap_or(0);
                let r_add = r_u64(raw, rp + 16).unwrap_or(0);
                let r_type = (r_info & 0xFFFF_FFFF) as u32;
                let nm = read_sym_name((r_info >> 32) as usize);
                rela_map.insert(r_off, (r_type, nm, r_add));
            }
        }
    }

    let mut out = Vec::with_capacity(helper_count as usize);
    for idx in 0..helper_count {
        let entry_va = helper_table_va + (idx as u64) * 8;
        let mask = compute_nep_helper_mask(meta_id, idx);

        if let Some((rtype, sym_name, r_add)) = rela_map.get(&entry_va) {
            if *rtype == 257 && !sym_name.is_empty() {
                // `R_AARCH64_ABS64` external libc import (`r_add - mask == 0` verified!)
                let plt_va = plt_by_name.get(sym_name).copied().unwrap_or(0);
                out.push(ExternalSymTarget::PltImport {
                    name: sym_name.clone(),
                    plt_va,
                });
                continue;
            } else if *rtype == 1027 {
                // `R_AARCH64_RELATIVE` internal function or global variable / string literal!
                let real_va = r_add.wrapping_sub(mask);
                // Check if `real_va` points to a readable ASCII literal or executable code
                let mut label = format!("nep_internal_0x{:x}", real_va);
                if let Some(foff) = mapper.va_to_off(real_va) {
                    let rem = &raw[foff..raw.len().min(foff + 48)];
                    let nul = rem.iter().position(|&b| b == 0).unwrap_or(0);
                    if (3..=40).contains(&nul)
                        && rem[..nul].iter().all(|&b| (0x20..0x7F).contains(&b))
                    {
                        let lit = String::from_utf8_lossy(&rem[..nul]);
                        let clean: String = lit
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                            .take(18)
                            .collect();
                        label = format!("nep_str_0x{:x}_{}", real_va, clean);
                    }
                }
                out.push(ExternalSymTarget::InternalVa {
                    name: label,
                    va: real_va,
                });
                continue;
            }
        }

        // Fallback if stored statically without `.rela.dyn`
        if let Some(raw_val) = mapper.read_u64_va(entry_va) {
            let real_va = raw_val.wrapping_sub(mask);
            out.push(ExternalSymTarget::InternalVa {
                name: format!("nep_internal_0x{:x}", real_va),
                va: real_va,
            });
        } else {
            out.push(ExternalSymTarget::Unresolved {
                name: format!("nep_helper_{}", idx),
                helper_index: idx,
            });
        }
    }
    out
}
