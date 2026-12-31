//! ELF64 Static Symbol Table (`.symtab` + `.strtab`) Appender for Rebuilt / De-virtualized Binaries.
//! Injects named `STT_FUNC` / `STT_OBJECT` symbols (such as `nep_vm_invoke`, `nep_vm_step`,
//! all 234 VM leaf handlers, and upgraded Native ARM64 functions) into the ELF64 section table
//! so IDA Pro, Ghidra, and `readelf -s` display clean function boundaries and names automatically.

use crate::util::binary_io::{r_u16, r_u32, r_u64, w_u16, w_u32, w_u64};

#[derive(Debug, Clone)]
pub struct ElfSymbolDef {
    pub name: String,
    pub va: u64,
    pub size: u64,
    pub is_func: bool,
}

pub fn append_elf64_symtab(raw: &[u8], syms: &[ElfSymbolDef]) -> Option<Vec<u8>> {
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || syms.is_empty() {
        return None;
    }
    let e_shoff = r_u64(raw, 40)? as usize;
    let e_shentsize = r_u16(raw, 58)? as usize;
    let e_shnum = r_u16(raw, 60)? as usize;
    let e_shstrndx = r_u16(raw, 62)? as usize;
    if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    if e_shoff + e_shnum * 64 > raw.len() {
        return None;
    }

    // Locate `.text` section index so function symbols carry an authentic `st_shndx`
    let shstr_hdr = e_shoff + e_shstrndx * 64;
    let old_shstr_off = r_u64(raw, shstr_hdr + 24)? as usize;
    let old_shstr_sz = r_u64(raw, shstr_hdr + 32)? as usize;
    if old_shstr_off + old_shstr_sz > raw.len() {
        return None;
    }
    let mut new_shstrtab = raw[old_shstr_off..old_shstr_off + old_shstr_sz].to_vec();

    let mut text_shndx = 1u16;
    let mut data_shndx = 1u16;
    for i in 1..e_shnum {
        let sh = e_shoff + i * 64;
        let noff = r_u32(raw, sh).unwrap_or(0) as usize;
        if noff < new_shstrtab.len() {
            let rem = &new_shstrtab[noff..];
            let end = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
            let nm = &rem[..end];
            if nm == b".text" {
                text_shndx = i as u16;
            } else if nm == b".data" {
                data_shndx = i as u16;
            }
        }
    }

    let symtab_name_off = new_shstrtab.len() as u32;
    new_shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name_off = new_shstrtab.len() as u32;
    new_shstrtab.extend_from_slice(b".strtab\0");

    // Build `.strtab` and `.symtab` (entry 0 is STN_UNDEF)
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // [0] NULL symbol

    for s in syms {
        if s.va == 0 || s.name.is_empty() {
            continue;
        }
        let st_name = strtab.len() as u32;
        strtab.extend_from_slice(s.name.as_bytes());
        strtab.push(0);

        let mut ent = [0u8; 24];
        w_u32(&mut ent, 0, st_name);
        // STB_GLOBAL (1 << 4) | STT_FUNC (2) or STT_OBJECT (1)
        ent[4] = (1 << 4) | if s.is_func { 2 } else { 1 };
        ent[5] = 0;
        w_u16(&mut ent, 6, if s.is_func { text_shndx } else { data_shndx });
        w_u64(&mut ent, 8, s.va);
        w_u64(&mut ent, 16, s.size);
        symtab.extend_from_slice(&ent);
    }

    // Copy existing section headers so we can append `.symtab`, `.strtab`, and updated `.shstrtab`
    let mut shdrs = raw[e_shoff..e_shoff + e_shnum * 64].to_vec();

    // Start appending payload right at current EOF (8-byte aligned)
    let mut out = raw.to_vec();
    while (out.len() & 7) != 0 {
        out.push(0);
    }

    let new_shstr_file_off = out.len() as u64;
    out.extend_from_slice(&new_shstrtab);
    while (out.len() & 7) != 0 {
        out.push(0);
    }

    let strtab_file_off = out.len() as u64;
    out.extend_from_slice(&strtab);
    while (out.len() & 7) != 0 {
        out.push(0);
    }

    let symtab_file_off = out.len() as u64;
    out.extend_from_slice(&symtab);
    while (out.len() & 7) != 0 {
        out.push(0);
    }

    // Update existing `.shstrtab` header entry
    let shstr_ent_off = e_shstrndx * 64;
    w_u64(&mut shdrs, shstr_ent_off + 24, new_shstr_file_off);
    w_u64(&mut shdrs, shstr_ent_off + 32, new_shstrtab.len() as u64);

    let strtab_sec_idx = e_shnum as u32;
    let mut strtab_sh = [0u8; 64];
    w_u32(&mut strtab_sh, 0, strtab_name_off);
    w_u32(&mut strtab_sh, 4, 3); // SHT_STRTAB
    w_u64(&mut strtab_sh, 24, strtab_file_off);
    w_u64(&mut strtab_sh, 32, strtab.len() as u64);
    w_u64(&mut strtab_sh, 48, 1);
    shdrs.extend_from_slice(&strtab_sh);

    let mut symtab_sh = [0u8; 64];
    w_u32(&mut symtab_sh, 0, symtab_name_off);
    w_u32(&mut symtab_sh, 4, 2); // SHT_SYMTAB
    w_u64(&mut symtab_sh, 24, symtab_file_off);
    w_u64(&mut symtab_sh, 32, symtab.len() as u64);
    w_u32(&mut symtab_sh, 40, strtab_sec_idx); // sh_link -> .strtab
    w_u32(&mut symtab_sh, 44, 1); // sh_info -> first global symbol index (1)
    w_u64(&mut symtab_sh, 48, 8);
    w_u64(&mut symtab_sh, 56, 24);
    shdrs.extend_from_slice(&symtab_sh);

    let new_shoff = out.len() as u64;
    out.extend_from_slice(&shdrs);
    let new_shnum = (e_shnum + 2) as u16;

    w_u64(&mut out, 40, new_shoff);
    w_u16(&mut out, 60, new_shnum);

    Some(out)
}
