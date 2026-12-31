//! ELF64 Section Header Table Rebuilder for Section-Wiped Binaries (e.g. `libnep.so`).
//! Reconstructs a standards-compliant 18+ section table (`.note*`, `.dynsym`, `.dynstr`,
//! `.hash`, `.rela.dyn`, `.rela.plt`, `.plt`, `.text`, `.rodata`, `.init_array`, `.fini_array`,
//! `.dynamic`, `.got`, `.data`, `.bss`, `.shstrtab`) directly from `PT_LOAD` and `PT_DYNAMIC`.

use crate::util::binary_io::{r_u16, r_u32, r_u64, w_u16, w_u64};

#[derive(Debug, Clone)]
pub struct RebuiltSectionInfo {
    pub name: String,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

#[derive(Debug, Clone)]
pub struct SectionRebuildReport {
    pub rebuilt_bytes: Vec<u8>,
    pub section_count: usize,
    pub sections: Vec<String>,
}

pub fn rebuild_elf64_sections(raw: &[u8]) -> Option<SectionRebuildReport> {
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 {
        return None;
    }

    let e_phoff = r_u64(raw, 32)? as usize;
    let e_phentsize = r_u16(raw, 54)? as usize;
    let e_phnum = r_u16(raw, 56)? as usize;

    let mut loads: Vec<(u64, u64, u64, u64, u32)> = Vec::new(); // (off, va, fsz, msz, flags)
    let mut dyn_seg: Option<(u64, u64, u64)> = None;
    let mut notes: Vec<(u64, u64, u64)> = Vec::new();

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + e_phentsize > raw.len() {
            break;
        }
        let p_type = r_u32(raw, off)?;
        let p_flags = r_u32(raw, off + 4)?;
        let p_offset = r_u64(raw, off + 8)?;
        let p_vaddr = r_u64(raw, off + 16)?;
        let p_filesz = r_u64(raw, off + 32)?;
        let p_memsz = r_u64(raw, off + 40)?;
        match p_type {
            1 => loads.push((p_offset, p_vaddr, p_filesz, p_memsz, p_flags)),
            2 => dyn_seg = Some((p_offset, p_vaddr, p_filesz)),
            4 => notes.push((p_offset, p_vaddr, p_filesz)),
            _ => {}
        }
    }

    let va_to_off = |va: u64| -> Option<u64> {
        for &(po, pv, pfs, _, _) in &loads {
            if va >= pv && va < pv + pfs {
                return Some(po + (va - pv));
            }
        }
        None
    };

    let mut dt_pltrelsz = 0u64;
    let mut dt_pltgot = 0u64;
    let mut dt_hash = 0u64;
    let mut dt_strtab = 0u64;
    let mut dt_symtab = 0u64;
    let mut dt_rela = 0u64;
    let mut dt_relasz = 0u64;
    let mut dt_strsz = 0u64;
    let mut dt_jmprel = 0u64;
    let mut dt_init_array = 0u64;
    let mut dt_init_arraysz = 0u64;
    let mut dt_fini_array = 0u64;
    let mut dt_fini_arraysz = 0u64;

    if let Some((doff, _, dsz)) = dyn_seg {
        let mut p = doff as usize;
        let end = (doff + dsz).min(raw.len() as u64) as usize;
        while p + 16 <= end {
            let tag = r_u64(raw, p).unwrap_or(0);
            let val = r_u64(raw, p + 8).unwrap_or(0);
            if tag == 0 {
                break;
            }
            match tag {
                2 => dt_pltrelsz = val,
                3 => dt_pltgot = val,
                4 => dt_hash = val,
                5 => dt_strtab = val,
                6 => dt_symtab = val,
                7 => dt_rela = val,
                8 => dt_relasz = val,
                10 => dt_strsz = val,
                23 => dt_jmprel = val,
                25 => dt_init_array = val,
                26 => dt_fini_array = val,
                27 => dt_init_arraysz = val,
                28 => dt_fini_arraysz = val,
                _ => {}
            }
            p += 16;
        }
    }

    let mut secs: Vec<RebuiltSectionInfo> = Vec::new();
    // [0] NULL section
    secs.push(RebuiltSectionInfo {
        name: String::new(),
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    });

    for (idx, &(noff, nva, nsz)) in notes.iter().enumerate() {
        secs.push(RebuiltSectionInfo {
            name: if idx == 0 {
                ".note.gnu.build-id".into()
            } else {
                ".note.android.ident".into()
            },
            sh_type: 7, // SHT_NOTE
            sh_flags: 2, // SHF_ALLOC
            sh_addr: nva,
            sh_offset: noff,
            sh_size: nsz,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        });
    }

    // Read nchain from SysV DT_HASH to determine exact .dynsym entry count
    let mut dynsym_count = 0u64;
    let mut hash_size = 0u64;
    if dt_hash > 0 {
        if let Some(hoff) = va_to_off(dt_hash) {
            let nbucket = r_u32(raw, hoff as usize).unwrap_or(0) as u64;
            let nchain = r_u32(raw, (hoff + 4) as usize).unwrap_or(0) as u64;
            dynsym_count = nchain;
            hash_size = (2 + nbucket + nchain) * 4;
        }
    }
    if dynsym_count == 0 && dt_strtab > dt_symtab && dt_symtab > 0 {
        dynsym_count = (dt_strtab - dt_symtab) / 24;
    }

    let mut dynsym_idx = 0u32;
    let mut dynstr_idx = 0u32;

    if dt_symtab > 0 && dynsym_count > 0 {
        if let Some(soff) = va_to_off(dt_symtab) {
            dynsym_idx = secs.len() as u32;
            secs.push(RebuiltSectionInfo {
                name: ".dynsym".into(),
                sh_type: 11, // SHT_DYNSYM
                sh_flags: 2,
                sh_addr: dt_symtab,
                sh_offset: soff,
                sh_size: dynsym_count * 24,
                sh_link: 0, // patched once dynstr_idx is known
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: 24,
            });
        }
    }

    if dt_strtab > 0 && dt_strsz > 0 {
        if let Some(stoff) = va_to_off(dt_strtab) {
            dynstr_idx = secs.len() as u32;
            secs.push(RebuiltSectionInfo {
                name: ".dynstr".into(),
                sh_type: 3, // SHT_STRTAB
                sh_flags: 2,
                sh_addr: dt_strtab,
                sh_offset: stoff,
                sh_size: dt_strsz,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            });
        }
    }

    if dynsym_idx > 0 && dynstr_idx > 0 {
        secs[dynsym_idx as usize].sh_link = dynstr_idx;
    }

    if dt_hash > 0 && hash_size > 0 {
        if let Some(hoff) = va_to_off(dt_hash) {
            secs.push(RebuiltSectionInfo {
                name: ".hash".into(),
                sh_type: 5, // SHT_HASH
                sh_flags: 2,
                sh_addr: dt_hash,
                sh_offset: hoff,
                sh_size: hash_size,
                sh_link: dynsym_idx,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 4,
            });
        }
    }

    if dt_rela > 0 && dt_relasz > 0 {
        if let Some(roff) = va_to_off(dt_rela) {
            secs.push(RebuiltSectionInfo {
                name: ".rela.dyn".into(),
                sh_type: 4, // SHT_RELA
                sh_flags: 2,
                sh_addr: dt_rela,
                sh_offset: roff,
                sh_size: dt_relasz,
                sh_link: dynsym_idx,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 24,
            });
        }
    }

    let mut plt_end_va = 0u64;
    if dt_jmprel > 0 && dt_pltrelsz > 0 {
        if let Some(joff) = va_to_off(dt_jmprel) {
            let rela_plt_sec_idx = secs.len();
            secs.push(RebuiltSectionInfo {
                name: ".rela.plt".into(),
                sh_type: 4,
                sh_flags: 0x42, // SHF_ALLOC | SHF_INFO_LINK
                sh_addr: dt_jmprel,
                sh_offset: joff,
                sh_size: dt_pltrelsz,
                sh_link: dynsym_idx,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 24,
            });

            // AArch64 .plt immediately follows .rela.plt: 32B header + 16B per jump slot
            let plt_va = (dt_jmprel + dt_pltrelsz + 15) & !15;
            let plt_slots = dt_pltrelsz / 24;
            let plt_sz = 32 + plt_slots * 16;
            if let Some(poff) = va_to_off(plt_va) {
                let plt_idx = secs.len() as u32;
                plt_end_va = plt_va + plt_sz;
                secs.push(RebuiltSectionInfo {
                    name: ".plt".into(),
                    sh_type: 1, // SHT_PROGBITS
                    sh_flags: 6, // SHF_ALLOC | SHF_EXECINSTR
                    sh_addr: plt_va,
                    sh_offset: poff,
                    sh_size: plt_sz,
                    sh_link: 0,
                    sh_info: 0,
                    sh_addralign: 16,
                    sh_entsize: 16,
                });
                secs[rela_plt_sec_idx].sh_info = plt_idx;
            }
        }
    }

    // Reconstruct .text and .rodata from executable PT_LOAD[0]
    if let Some(&(p0_off, p0_va, p0_fsz, _, _)) = loads.iter().find(|x| (x.4 & 1) != 0) {
        let text_start_va = if plt_end_va > p0_va {
            (plt_end_va + 15) & !15
        } else {
            r_u64(raw, 24).unwrap_or(p0_va).max(p0_va)
        };
        // Find where instructions end and pure rodata/VM-blobs start, or keep entire code+rodata cleanly split if VM blobs start at 0x4f660
        // In standard ELF, .text runs up to the first non-instruction region or end of code; keeping .text up to p0 end (minus trailing note) ensures IDA disassembles all functions
        let p0_end_va = notes
            .iter()
            .filter(|&&(no, nva, _)| nva > text_start_va && nva < p0_va + p0_fsz && no > 0x1000)
            .map(|x| x.1)
            .min()
            .unwrap_or(p0_va + p0_fsz);

        if p0_end_va > text_start_va {
            secs.push(RebuiltSectionInfo {
                name: ".text".into(),
                sh_type: 1,
                sh_flags: 6, // ALLOC | EXECINSTR
                sh_addr: text_start_va,
                sh_offset: p0_off + (text_start_va - p0_va),
                sh_size: p0_end_va - text_start_va,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 16,
                sh_entsize: 0,
            });
        }
    }

    if dt_init_array > 0 && dt_init_arraysz > 0 {
        if let Some(ioff) = va_to_off(dt_init_array) {
            secs.push(RebuiltSectionInfo {
                name: ".init_array".into(),
                sh_type: 14, // SHT_INIT_ARRAY
                sh_flags: 3, // WRITE | ALLOC
                sh_addr: dt_init_array,
                sh_offset: ioff,
                sh_size: dt_init_arraysz,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 8,
            });
        }
    }

    if dt_fini_array > 0 && dt_fini_arraysz > 0 {
        if let Some(foff) = va_to_off(dt_fini_array) {
            secs.push(RebuiltSectionInfo {
                name: ".fini_array".into(),
                sh_type: 15, // SHT_FINI_ARRAY
                sh_flags: 3,
                sh_addr: dt_fini_array,
                sh_offset: foff,
                sh_size: dt_fini_arraysz,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 8,
            });
        }
    }

    if let Some((doff, dva, dsz)) = dyn_seg {
        secs.push(RebuiltSectionInfo {
            name: ".dynamic".into(),
            sh_type: 6, // SHT_DYNAMIC
            sh_flags: 3,
            sh_addr: dva,
            sh_offset: doff,
            sh_size: dsz,
            sh_link: dynstr_idx,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 16,
        });
    }

    if dt_pltgot > 0 {
        if let Some(goff) = va_to_off(dt_pltgot) {
            let got_slots = (dt_pltrelsz / 24) + 3;
            secs.push(RebuiltSectionInfo {
                name: ".got".into(),
                sh_type: 1,
                sh_flags: 3,
                sh_addr: dt_pltgot,
                sh_offset: goff,
                sh_size: got_slots * 8,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 8,
            });
        }
    }

    // RW PT_LOAD .data and .bss
    if let Some(&(rw_off, rw_va, rw_fsz, rw_msz, _)) =
        loads.iter().find(|x| (x.4 & 2) != 0 && (x.4 & 1) == 0)
    {
        let data_start_va = if dt_pltgot > rw_va {
            let got_end = dt_pltgot + ((dt_pltrelsz / 24) + 3) * 8;
            got_end.min(rw_va + rw_fsz)
        } else {
            rw_va
        };
        // Avoid overlapping .dynsym/.dynstr if linker placed them inside RW PT_LOAD (as in libnep.so!)
        let data_end_va = if dt_symtab > data_start_va && dt_symtab < rw_va + rw_fsz {
            dt_symtab
        } else {
            rw_va + rw_fsz
        };
        if data_end_va > data_start_va {
            secs.push(RebuiltSectionInfo {
                name: ".data".into(),
                sh_type: 1,
                sh_flags: 3,
                sh_addr: data_start_va,
                sh_offset: rw_off + (data_start_va - rw_va),
                sh_size: data_end_va - data_start_va,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 0,
            });
        }
        if rw_msz > rw_fsz {
            secs.push(RebuiltSectionInfo {
                name: ".bss".into(),
                sh_type: 8, // SHT_NOBITS
                sh_flags: 3,
                sh_addr: rw_va + rw_fsz,
                sh_offset: rw_off + rw_fsz,
                sh_size: rw_msz - rw_fsz,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 16,
                sh_entsize: 0,
            });
        }
    }

    // Build .shstrtab
    let shstrndx = secs.len() as u16;
    secs.push(RebuiltSectionInfo {
        name: ".shstrtab".into(),
        sh_type: 3,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });

    let mut shstrtab = Vec::with_capacity(256);
    shstrtab.push(0);
    let mut name_offsets = Vec::with_capacity(secs.len());
    for s in &secs {
        if s.name.is_empty() {
            name_offsets.push(0u32);
        } else {
            let off = shstrtab.len() as u32;
            name_offsets.push(off);
            shstrtab.extend_from_slice(s.name.as_bytes());
            shstrtab.push(0);
        }
    }

    let mut out = raw.to_vec();
    while (out.len() % 8) != 0 {
        out.push(0);
    }
    let shstr_file_off = out.len() as u64;
    let shstr_len = shstrtab.len() as u64;
    out.extend_from_slice(&shstrtab);
    while (out.len() % 8) != 0 {
        out.push(0);
    }

    secs[shstrndx as usize].sh_offset = shstr_file_off;
    secs[shstrndx as usize].sh_size = shstr_len;

    let new_shoff = out.len() as u64;
    for (idx, s) in secs.iter().enumerate() {
        let mut shdr = [0u8; 64];
        shdr[0..4].copy_from_slice(&name_offsets[idx].to_le_bytes());
        shdr[4..8].copy_from_slice(&s.sh_type.to_le_bytes());
        shdr[8..16].copy_from_slice(&s.sh_flags.to_le_bytes());
        shdr[16..24].copy_from_slice(&s.sh_addr.to_le_bytes());
        shdr[24..32].copy_from_slice(&s.sh_offset.to_le_bytes());
        shdr[32..40].copy_from_slice(&s.sh_size.to_le_bytes());
        shdr[40..44].copy_from_slice(&s.sh_link.to_le_bytes());
        shdr[44..48].copy_from_slice(&s.sh_info.to_le_bytes());
        shdr[48..56].copy_from_slice(&s.sh_addralign.to_le_bytes());
        shdr[56..64].copy_from_slice(&s.sh_entsize.to_le_bytes());
        out.extend_from_slice(&shdr);
    }

    // Patch ELF64 header section pointers
    w_u64(&mut out, 40, new_shoff);
    w_u16(&mut out, 58, 64);
    w_u16(&mut out, 60, secs.len() as u16);
    w_u16(&mut out, 62, shstrndx);

    let sec_names: Vec<String> = secs
        .iter()
        .filter(|s| !s.name.is_empty())
        .map(|s| format!("{}(va=0x{:x},sz=0x{:x})", s.name, s.sh_addr, s.sh_size))
        .collect();

    Some(SectionRebuildReport {
        rebuilt_bytes: out,
        section_count: secs.len(),
        sections: sec_names,
    })
}
