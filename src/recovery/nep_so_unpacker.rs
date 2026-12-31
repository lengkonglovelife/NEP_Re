//! Static Unpacker & Structural Restorer for NEP SO Shell (`isSoProtect: true`).
//! Reverses all 5 packer transformations discovered in `libunisec.so` (`0x132000`) & `libGame.so` (`0xaf6c000`):
//! 1. Decrypts `.rodata` (`[entry+0x1020, +0x1028]`) via `b.rotate_left(3) ^ 0x37`
//! 2. Restores real `.dynstr` (`[entry+0x1030, +0x1038]`) from shell backup at `entry+0x1150` via `b.rotate_left(3) ^ 0x37`,
//!    reviving all 3,579+ / 4,424+ mangled C++ & JNI symbol names!
//! 3. Restores original `e_entry` / `DT_INIT` target (`*(u64*)(entry+0x1060)`)
//! 4. Decrypts page-encrypted code blocks (`[entry+0x1050, +0x1058]`) via `b.rotate_left(3) ^ 0x47` when `flag3 >= 1`
//! 5. Decrypts `.shstrtab` (`XOR 0xBB`) in-place and fixes `.dynsym` section header `sh_addr`.

use crate::util::binary_io::{r_i32, r_u16, r_u32, r_u64, w_u32, w_u64};

#[derive(Debug, Clone)]
pub struct NepSoUnpackReport {
    pub unpacked_bytes: Vec<u8>,
    pub shell_entry_va: u64,
    pub restored_init_va: u64,
    pub rodata_decrypted_range: (u64, u64),
    pub dynstr_restored_range: (u64, u64),
    pub code_decrypted_range: Option<(u64, u64)>,
    pub shstrtab_decrypted: bool,
    pub shell_pt_load_neutralized: bool,
    pub revived_symbols_sample: Vec<String>,
}

#[inline]
fn dec_rol3_xor(b: u8, key: u8) -> u8 {
    b.rotate_left(3) ^ key
}

pub fn unpack_nep_so_shell(raw: &[u8]) -> Option<NepSoUnpackReport> {
    if raw.len() < 0x2000 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 {
        return None;
    }

    let entry_va = r_u64(raw, 24)?;
    if entry_va == 0 {
        return None;
    }
    let e_phoff = r_u64(raw, 32)? as usize;
    let e_shoff = r_u64(raw, 40)? as usize;
    let e_phentsize = r_u16(raw, 54)? as usize;
    let e_phnum = r_u16(raw, 56)? as usize;
    let e_shentsize = r_u16(raw, 58)? as usize;
    let e_shnum = r_u16(raw, 60)? as usize;
    let e_shstrndx = r_u16(raw, 62)? as usize;

    let mut pt_loads: Vec<(u64, u64, u64)> = Vec::new(); // (off, va, filesz)
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + e_phentsize > raw.len() {
            break;
        }
        if r_u32(raw, off) == Some(1) {
            pt_loads.push((
                r_u64(raw, off + 8)?,
                r_u64(raw, off + 16)?,
                r_u64(raw, off + 32)?,
            ));
        }
    }

    let va_to_off = |va: u64| -> Option<usize> {
        for &(po, pv, pfs) in &pt_loads {
            if va >= pv && va < pv + pfs {
                let fo = (po + (va - pv)) as usize;
                if fo < raw.len() {
                    return Some(fo);
                }
            }
        }
        None
    };

    let cfg_off = va_to_off(entry_va.checked_add(0x1000)?)?;
    if cfg_off + 0x150 > raw.len() {
        return None;
    }

    let flag0 = r_i32(raw, cfg_off)?;
    let flag1 = r_i32(raw, cfg_off + 4)?;
    let flag2 = r_i32(raw, cfg_off + 8)?;
    let flag3 = r_i32(raw, cfg_off + 12)?;

    // Verify NEP SO Shell config signature (typically 0xab, 0xcd, 0xef or valid ranges)
    if flag0 <= 0 && flag1 <= 0 && flag2 <= 0 {
        return None;
    }

    let rodata_va = r_u64(raw, cfg_off + 0x20)?;
    let rodata_sz = r_u64(raw, cfg_off + 0x28)?;
    let dynstr_va = r_u64(raw, cfg_off + 0x30)?;
    let dynstr_sz = r_u64(raw, cfg_off + 0x38)?;
    let code_va = r_u64(raw, cfg_off + 0x50)?;
    let code_sz = r_u64(raw, cfg_off + 0x58)?;
    let orig_init_va = r_u64(raw, cfg_off + 0x60)?;

    let mut out = raw.to_vec();

    // Stage 1: Decrypt .rodata in-place (ROL8(b, 3) ^ 0x37)
    if flag0 >= 1 && rodata_sz > 0 {
        if let Some(roff) = va_to_off(rodata_va) {
            let end = roff.saturating_add(rodata_sz as usize).min(out.len());
            for b in &mut out[roff..end] {
                *b = dec_rol3_xor(*b, 0x37);
            }
        }
    }

    // Stage 2: Restore .dynstr from shell backup (`cfg_off + 0x150`) via ROL8(b, 3) ^ 0x37
    let mut revived_symbols_sample = Vec::new();
    if flag1 >= 1 && dynstr_sz > 0 {
        let src_start = cfg_off + 0x150;
        let src_end = src_start.saturating_add(dynstr_sz as usize);
        if let (Some(dst_start), Some(enc_backup)) =
            (va_to_off(dynstr_va), raw.get(src_start..src_end))
        {
            let dst_end = dst_start.saturating_add(dynstr_sz as usize).min(out.len());
            let copy_len = (dst_end - dst_start).min(enc_backup.len());
            for i in 0..copy_len {
                out[dst_start + i] = dec_rol3_xor(enc_backup[i], 0x37);
            }
            // Extract sample revived symbol names
            for sym_bytes in out[dst_start..dst_start + copy_len].split(|&b| b == 0) {
                if sym_bytes.len() >= 4 {
                    let s = String::from_utf8_lossy(sym_bytes);
                    if !s.starts_with("__cxa") && !s.starts_with("__stack") {
                        revived_symbols_sample.push(s.into_owned());
                        if revived_symbols_sample.len() >= 15 {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Stage 3: Restore original Elf64_Ehdr entry (from backup at cfg_off + 0x100, preserving valid phoff/shoff)
    if flag2 >= 1 && cfg_off + 0x140 <= raw.len() {
        let backup_ehdr = &raw[cfg_off + 0x100..cfg_off + 0x140];
        if &backup_ehdr[0..4] == b"\x7fELF" {
            let orig_e_entry = r_u64(backup_ehdr, 24).unwrap_or(0);
            let target_entry = if orig_e_entry != 0 && orig_e_entry != entry_va {
                orig_e_entry
            } else {
                orig_init_va
            };
            w_u64(&mut out, 24, target_entry);
        } else {
            w_u64(&mut out, 24, orig_init_va);
        }
    } else {
        w_u64(&mut out, 24, orig_init_va);
    }

    // Stage 4: Optional encrypted code pages (`ROL8(b, 3) ^ 0x47`)
    let mut code_decrypted_range = None;
    if flag3 >= 1 && code_sz > 0 {
        if let Some(coff) = va_to_off(code_va) {
            let csz = code_sz as usize;
            if csz > 0x1000 {
                let pages = csz >> 12;
                for pg in 0..pages {
                    let p_start = coff + (pg << 12);
                    let p_end = (p_start + 0x100).min(out.len());
                    for b in &mut out[p_start..p_end] {
                        *b = dec_rol3_xor(*b, 0x47);
                    }
                }
            } else {
                let end = coff.saturating_add(csz).min(out.len());
                for b in &mut out[coff..end] {
                    *b = dec_rol3_xor(*b, 0x47);
                }
            }
            code_decrypted_range = Some((code_va, code_sz));
        }
    }

    // Stage 5: Decrypt `.shstrtab` (XOR 0xBB) in-place & fix `.dynsym` sh_addr
    let mut shstrtab_decrypted = false;
    if e_shoff > 0
        && e_shnum > 0
        && e_shoff + e_shnum * e_shentsize <= out.len()
        && e_shstrndx < e_shnum
    {
        let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
        let shstr_off = r_u64(&out, shstr_hdr + 24).unwrap_or(0) as usize;
        let shstr_sz = r_u64(&out, shstr_hdr + 32).unwrap_or(0) as usize;

        if shstr_off + shstr_sz <= out.len() && out[shstr_off..].starts_with(&[0xBB, 0x95]) {
            // Collect plaintext exception ranges (like ".note.gnu.build-id\0") first
            let mut plain_mask = vec![false; shstr_sz];
            for i in 0..e_shnum {
                let soff = e_shoff + i * e_shentsize;
                let sname_idx = r_u32(&out, soff).unwrap_or(0) as usize;
                if sname_idx < shstr_sz && out[shstr_off + sname_idx] == b'.' {
                    let mut k = sname_idx;
                    while k < shstr_sz && out[shstr_off + k] != 0 {
                        plain_mask[k] = true;
                        k += 1;
                    }
                    if k < shstr_sz {
                        plain_mask[k] = true; // keep trailing NUL
                    }
                }
            }
            for k in 0..shstr_sz {
                if !plain_mask[k] {
                    out[shstr_off + k] ^= 0xBB;
                }
            }
            shstrtab_decrypted = true;
        }

        // Fix `.dynsym`, `.hash`, and `.gnu.hash` `sh_addr` AND `PT_DYNAMIC` tags if shell hijacked them into `>= entry_va`!
        let mut orig_dynsym_va = 0u64;
        let mut orig_hash_va = 0u64;
        let mut orig_gnuhash_va = 0u64;

        for i in 0..e_shnum {
            let soff = e_shoff + i * e_shentsize;
            let sh_type = r_u32(&out, soff + 4).unwrap_or(0);
            let mut sh_addr = r_u64(&out, soff + 16).unwrap_or(0);
            let sh_offset = r_u64(&out, soff + 24).unwrap_or(0);
            if sh_addr >= entry_va && sh_offset < entry_va && matches!(sh_type, 11 | 5 | 0x6FFF_FFF6)
            {
                sh_addr = sh_offset;
                w_u64(&mut out, soff + 16, sh_addr);
            }
            match sh_type {
                11 => orig_dynsym_va = sh_addr,
                5 => orig_hash_va = sh_addr,
                0x6FFF_FFF6 => orig_gnuhash_va = sh_addr,
                _ => {}
            }
        }

        // Sync `PT_DYNAMIC` (`DT_SYMTAB=6`, `DT_HASH=4`, `DT_GNU_HASH=0x6ffffef5`) back to authentic sections
        for i in 0..e_phnum {
            let poff = e_phoff + i * e_phentsize;
            if poff + e_phentsize <= out.len() && r_u32(&out, poff) == Some(2) {
                let d_off = r_u64(&out, poff + 8).unwrap_or(0) as usize;
                let d_sz = r_u64(&out, poff + 32).unwrap_or(0) as usize;
                let mut dp = d_off;
                let dend = d_off.saturating_add(d_sz).min(out.len());
                while dp + 16 <= dend {
                    let tg = r_u64(&out, dp).unwrap_or(0);
                    let vl = r_u64(&out, dp + 8).unwrap_or(0);
                    if tg == 0 {
                        break;
                    }
                    if vl >= entry_va {
                        match tg {
                            6 if orig_dynsym_va > 0 => w_u64(&mut out, dp + 8, orig_dynsym_va),
                            4 if orig_hash_va > 0 => w_u64(&mut out, dp + 8, orig_hash_va),
                            0x6FFF_FEF5 if orig_gnuhash_va > 0 => {
                                w_u64(&mut out, dp + 8, orig_gnuhash_va)
                            }
                            _ => {}
                        }
                    }
                    dp += 16;
                }
            }
        }
    }

    // Stage 6: Neutralize appended shell `PT_LOAD` segment (`p_vaddr == entry_va` -> `PT_NULL = 0`)
    // so IDA/Ghidra no longer maps the dead unpacker stub over virtual memory.
    let mut shell_pt_load_neutralized = false;
    for i in 0..e_phnum {
        let poff = e_phoff + i * e_phentsize;
        if poff + e_phentsize <= out.len() {
            let p_type = r_u32(&out, poff).unwrap_or(0);
            let p_vaddr = r_u64(&out, poff + 16).unwrap_or(0);
            if p_type == 1 && p_vaddr == entry_va {
                w_u32(&mut out, poff, 0); // PT_NULL
                shell_pt_load_neutralized = true;
            }
        }
    }

    Some(NepSoUnpackReport {
        unpacked_bytes: out,
        shell_entry_va: entry_va,
        restored_init_va: orig_init_va,
        rodata_decrypted_range: (rodata_va, rodata_sz),
        dynstr_restored_range: (dynstr_va, dynstr_sz),
        code_decrypted_range,
        shstrtab_decrypted,
        shell_pt_load_neutralized,
        revived_symbols_sample,
    })
}
