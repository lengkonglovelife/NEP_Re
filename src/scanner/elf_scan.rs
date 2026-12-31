//! Deep ELF32/ELF64 & AArch64 De-virtualization / Packer Signature Scanner.

use crate::util::binary_io::{r_u16, r_u32, r_u64};
use crate::util::crypto_hash::{sha256_hex, shannon_entropy};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PtLoadInfo {
    pub index: usize,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags_str: String,
    pub is_exec: bool,
    pub is_rwx: bool,
    pub entropy: f64,
}

#[derive(Debug, Clone)]
pub struct SoScanRecord {
    pub rel_path: String,
    pub file_name: String,
    pub size: u64,
    pub sha256_prefix: String,
    pub arch: String,
    pub is_64bit: bool,
    pub entry_va: u64,
    pub sh_num: u16,
    pub sh_zeroed_count: u16,
    pub shstr_xor_0xbb: bool,
    pub has_text_section: bool,
    pub decoded_sections_sample: Vec<String>,
    pub pt_loads: Vec<PtLoadInfo>,
    pub init_array_count: usize,
    pub export_count: usize,
    pub import_count: usize,
    pub java_export_count: usize,
    pub java_exports_sample: Vec<String>,
    pub obfuscated_export_count: usize,
    pub non_plt_br_count: usize,
    pub plt_br_count: usize,
    pub ret_count: usize,
    pub svc_count: usize,
    pub nep_encrypted_ibr_vm_count: usize,
    pub nep_ibr_sample_vas: Vec<u64>,
    pub nep_so_unpacker_stub_va: Option<u64>,
    pub ollvm_cff_csel_count: usize,
    pub ollvm_cff_sample_vas: Vec<u64>,
    pub ollvm_bcf_xy_count: usize,
    pub ollvm_datadiv_count: usize,
    pub full_reg_save_stub_count: usize,
    pub string_markers: Vec<String>,
    pub severity_tier: String,
    pub classifications: Vec<String>,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack.windows(needle.len()).filter(|w| *w == needle).count()
}

fn is_obfuscated_sym_name(s: &str) -> bool {
    if s.len() < 8 {
        return false;
    }
    s.bytes().any(|b| {
        matches!(
            b,
            b'!' | b'#' | b'*' | b'+' | b'-' | b'/' | b'=' | b'?' | b'@' | b'[' | b']' | b'(' | b')'
        )
    })
}

fn is_bcf_xy_sym(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("x.").or_else(|| s.strip_prefix("y.")) {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

pub fn scan_single_elf(
    fp: &Path,
    apk_root: &Path,
    protected_so_list: &[String],
) -> Option<SoScanRecord> {
    let data = fs::read(fp).ok()?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return None;
    }

    let rel_path = fp
        .strip_prefix(apk_root)
        .unwrap_or(fp)
        .to_string_lossy()
        .replace('\\', "/");
    let file_name = fp
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let is_64bit = data[4] == 2;
    let e_machine = r_u16(&data, 18)?;
    let arch = match e_machine {
        183 => "AArch64",
        40 => "ARM32",
        3 => "x86",
        62 => "x86_64",
        _ => "Other",
    }
    .to_string();

    let (entry_va, e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) =
        if is_64bit {
            (
                r_u64(&data, 24)?,
                r_u64(&data, 32)? as usize,
                r_u64(&data, 40)? as usize,
                r_u16(&data, 54)? as usize,
                r_u16(&data, 56)? as usize,
                r_u16(&data, 58)? as usize,
                r_u16(&data, 60)?,
                r_u16(&data, 62)?,
            )
        } else {
            (
                r_u32(&data, 24)? as u64,
                r_u32(&data, 28)? as usize,
                r_u32(&data, 32)? as usize,
                r_u16(&data, 42)? as usize,
                r_u16(&data, 44)? as usize,
                r_u16(&data, 46)? as usize,
                r_u16(&data, 48)?,
                r_u16(&data, 50)?,
            )
        };

    let mut pt_loads = Vec::new();
    let mut dyn_off = 0usize;
    let mut dyn_sz = 0usize;

    for i in 0..e_phnum {
        let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
        if off.saturating_add(e_phentsize) > data.len() {
            break;
        }
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64bit {
            (
                r_u32(&data, off).unwrap_or(0),
                r_u32(&data, off + 4).unwrap_or(0),
                r_u64(&data, off + 8).unwrap_or(0),
                r_u64(&data, off + 16).unwrap_or(0),
                r_u64(&data, off + 32).unwrap_or(0),
                r_u64(&data, off + 40).unwrap_or(0),
            )
        } else {
            (
                r_u32(&data, off).unwrap_or(0),
                r_u32(&data, off + 24).unwrap_or(0),
                r_u32(&data, off + 4).unwrap_or(0) as u64,
                r_u32(&data, off + 8).unwrap_or(0) as u64,
                r_u32(&data, off + 16).unwrap_or(0) as u64,
                r_u32(&data, off + 20).unwrap_or(0) as u64,
            )
        };

        if p_type == 1 {
            let f_str = format!(
                "{}{}{}",
                if (p_flags & 4) != 0 { "R" } else { "-" },
                if (p_flags & 2) != 0 { "W" } else { "-" },
                if (p_flags & 1) != 0 { "X" } else { "-" }
            );
            let sample_end = (p_offset as usize)
                .saturating_add((p_filesz as usize).min(4 * 1024 * 1024))
                .min(data.len());
            let seg_slice = data.get((p_offset as usize)..sample_end).unwrap_or(&[]);
            let ent = shannon_entropy(seg_slice);
            pt_loads.push(PtLoadInfo {
                index: pt_loads.len(),
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
                flags_str: f_str,
                is_exec: (p_flags & 1) != 0,
                is_rwx: (p_flags & 7) == 7,
                entropy: (ent * 1000.0).round() / 1000.0,
            });
        } else if p_type == 2 {
            dyn_off = p_offset as usize;
            dyn_sz = p_filesz as usize;
        }
    }

    let vaddr_to_off = |va: u64| -> Option<usize> {
        for seg in &pt_loads {
            if va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.filesz) {
                let off = seg.offset.saturating_add(va - seg.vaddr) as usize;
                if off < data.len() {
                    return Some(off);
                }
            }
        }
        None
    };

    let mut sh_zeroed_count = 0u16;
    let mut shstr_xor_0xbb = false;
    let mut has_text_section = false;
    let mut decoded_sections_sample = Vec::new();

    if e_shoff > 0
        && e_shnum > 0
        && e_shoff.saturating_add((e_shnum as usize).saturating_mul(e_shentsize)) <= data.len()
    {
        let mut shstr_slice: &[u8] = &[];
        if e_shstrndx < e_shnum {
            let shstr_hdr = e_shoff + (e_shstrndx as usize) * e_shentsize;
            let (so, ssz) = if is_64bit {
                (
                    r_u64(&data, shstr_hdr + 24).unwrap_or(0) as usize,
                    r_u64(&data, shstr_hdr + 32).unwrap_or(0) as usize,
                )
            } else {
                (
                    r_u32(&data, shstr_hdr + 16).unwrap_or(0) as usize,
                    r_u32(&data, shstr_hdr + 20).unwrap_or(0) as usize,
                )
            };
            shstr_slice = data.get(so..so.saturating_add(ssz)).unwrap_or(&[]);
            if shstr_slice.starts_with(&[0xBB, 0x95]) {
                shstr_xor_0xbb = true;
            }
        }

        for i in 0..(e_shnum as usize) {
            let soff = e_shoff + i * e_shentsize;
            let sh_name = r_u32(&data, soff).unwrap_or(0) as usize;
            let sh_type = r_u32(&data, soff + 4).unwrap_or(0);
            if i > 0 && sh_type == 0 {
                sh_zeroed_count += 1;
            }
            if sh_name < shstr_slice.len() {
                let sname = if shstr_xor_0xbb {
                    if shstr_slice[sh_name] == b'.' {
                        let end = shstr_slice[sh_name..]
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(0);
                        String::from_utf8_lossy(&shstr_slice[sh_name..sh_name + end]).into_owned()
                    } else {
                        let dec: Vec<u8> = shstr_slice[sh_name..]
                            .iter()
                            .take_while(|&&b| b != 0xBB && b != 0x00)
                            .map(|&b| b ^ 0xBB)
                            .collect();
                        String::from_utf8_lossy(&dec).into_owned()
                    }
                } else {
                    let end = shstr_slice[sh_name..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(0);
                    String::from_utf8_lossy(&shstr_slice[sh_name..sh_name + end]).into_owned()
                };
                if !shstr_xor_0xbb && sname == ".text" {
                    has_text_section = true;
                }
                if !sname.is_empty() && decoded_sections_sample.len() < 12 {
                    decoded_sections_sample.push(sname);
                }
            }
        }
    }

    let mut init_array_count = 0usize;
    let mut export_count = 0usize;
    let mut import_count = 0usize;
    let mut java_export_count = 0usize;
    let mut java_exports_sample = Vec::new();
    let mut obfuscated_export_count = 0usize;
    let mut ollvm_bcf_xy_count = 0usize;

    if dyn_off > 0 && dyn_sz > 0 && dyn_off < data.len() {
        let step = if is_64bit { 16 } else { 8 };
        let end = dyn_off.saturating_add(dyn_sz).min(data.len());
        let mut strtab_va = 0u64;
        let mut strtab_sz = 0usize;
        let mut symtab_va = 0u64;
        let mut init_arr_sz = 0usize;

        let mut p = dyn_off;
        while p + step <= end {
            let (tag, val) = if is_64bit {
                (r_u64(&data, p).unwrap_or(0), r_u64(&data, p + 8).unwrap_or(0))
            } else {
                (
                    r_u32(&data, p).unwrap_or(0) as u64,
                    r_u32(&data, p + 4).unwrap_or(0) as u64,
                )
            };
            if tag == 0 {
                break;
            }
            match tag {
                5 => strtab_va = val,
                6 => symtab_va = val,
                10 => strtab_sz = val as usize,
                27 => init_arr_sz = val as usize,
                _ => {}
            }
            p += step;
        }
        init_array_count = init_arr_sz / if is_64bit { 8 } else { 4 };

        if let (Some(sym_off), Some(str_off)) = (vaddr_to_off(symtab_va), vaddr_to_off(strtab_va)) {
            let dynstr = data
                .get(str_off..str_off.saturating_add(strtab_sz).min(data.len()))
                .unwrap_or(&[]);
            let sym_step = if is_64bit { 24 } else { 16 };
            let max_syms = if str_off > sym_off {
                (str_off - sym_off) / sym_step
            } else {
                20_000
            }
            .min(50_000);

            for si in 1..max_syms {
                let sp = sym_off + si * sym_step;
                if sp + sym_step > data.len() {
                    break;
                }
                let (st_name, st_shndx, st_value) = if is_64bit {
                    (
                        r_u32(&data, sp).unwrap_or(0) as usize,
                        r_u16(&data, sp + 6).unwrap_or(0),
                        r_u64(&data, sp + 8).unwrap_or(0),
                    )
                } else {
                    (
                        r_u32(&data, sp).unwrap_or(0) as usize,
                        r_u16(&data, sp + 14).unwrap_or(0),
                        r_u32(&data, sp + 4).unwrap_or(0) as u64,
                    )
                };
                if st_name >= dynstr.len() {
                    break;
                }
                let nul = match dynstr[st_name..].iter().position(|&b| b == 0) {
                    Some(n) => n,
                    None => continue,
                };
                if nul == 0 {
                    continue;
                }
                let sname = String::from_utf8_lossy(&dynstr[st_name..st_name + nul]);
                if st_shndx != 0 && st_value != 0 {
                    export_count += 1;
                    if sname.starts_with("Java_") {
                        java_export_count += 1;
                        if java_exports_sample.len() < 8 {
                            java_exports_sample.push(sname.to_string());
                        }
                    }
                    if is_obfuscated_sym_name(&sname) {
                        obfuscated_export_count += 1;
                    }
                    if is_bcf_xy_sym(&sname) {
                        ollvm_bcf_xy_count += 1;
                    }
                } else if st_shndx == 0 {
                    import_count += 1;
                }
            }
        }
    }

    let mut non_plt_br_count = 0usize;
    let mut plt_br_count = 0usize;
    let mut ret_count = 0usize;
    let mut svc_count = 0usize;
    let mut nep_encrypted_ibr_vm_count = 0usize;
    let mut nep_ibr_sample_vas = Vec::new();
    let mut nep_so_unpacker_stub_va = None;
    let mut ollvm_cff_csel_count = 0usize;
    let mut ollvm_cff_sample_vas = Vec::new();
    let mut full_reg_save_stub_count = 0usize;

    if e_machine == 183 {
        for seg in &pt_loads {
            if !seg.is_exec {
                continue;
            }
            let start = seg.offset as usize;
            let end = start.saturating_add(seg.filesz as usize).min(data.len());
            let code = match data.get(start..end) {
                Some(s) if s.len() >= 16 => s,
                _ => continue,
            };
            let n_ins = code.len() / 4;
            let mut consec_stp = 0usize;

            for idx in 0..n_ins {
                let off = idx * 4;
                let ins = u32::from_le_bytes([
                    code[off],
                    code[off + 1],
                    code[off + 2],
                    code[off + 3],
                ]);
                let va = seg.vaddr + (off as u64);

                if (ins & 0xFC40_0000) == 0xA800_0000 {
                    consec_stp += 1;
                    if consec_stp == 8 {
                        full_reg_save_stub_count += 1;
                    }
                } else {
                    consec_stp = 0;
                }

                if ins == 0xD65F_03C0 {
                    ret_count += 1;
                    continue;
                }
                if ins == 0xD400_0001 {
                    svc_count += 1;
                    continue;
                }

                if seg.vaddr > 0
                    && seg.vaddr == entry_va
                    && (ins & 0xFFFF_FFE0) == 0x5288_AFE0
                    && idx >= 12
                {
                    let mut has_adr = false;
                    for back in 1..=16 {
                        let p_off = (idx - back) * 4;
                        let p_ins = u32::from_le_bytes([
                            code[p_off],
                            code[p_off + 1],
                            code[p_off + 2],
                            code[p_off + 3],
                        ]);
                        if (p_ins & 0x9F00_0000) == 0x1000_0000 {
                            has_adr = true;
                            break;
                        }
                    }
                    if has_adr && nep_so_unpacker_stub_va.is_none() {
                        nep_so_unpacker_stub_va = Some(seg.vaddr);
                    }
                }

                if (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
                    let rn = (ins >> 5) & 0x1F;
                    let mut is_plt = false;
                    if (rn == 17 || rn == 16) && idx >= 3 {
                        for back in 1..=3 {
                            let p_off = (idx - back) * 4;
                            let p_ins = u32::from_le_bytes([
                                code[p_off],
                                code[p_off + 1],
                                code[p_off + 2],
                                code[p_off + 3],
                            ]);
                            if (p_ins & 0x9F00_001F) == 0x9000_0010 {
                                is_plt = true;
                                break;
                            }
                        }
                    }

                    if is_plt {
                        plt_br_count += 1;
                    } else {
                        non_plt_br_count += 1;
                        if idx >= 2 {
                            let p1_off = (idx - 1) * 4;
                            let p2_off = (idx - 2) * 4;
                            let p1 = u32::from_le_bytes([
                                code[p1_off],
                                code[p1_off + 1],
                                code[p1_off + 2],
                                code[p1_off + 3],
                            ]);
                            let p2 = u32::from_le_bytes([
                                code[p2_off],
                                code[p2_off + 1],
                                code[p2_off + 2],
                                code[p2_off + 3],
                            ]);
                            let is_sub_or_add_64 = (p1 & 0xFF20_0000) == 0xCB00_0000
                                || (p1 & 0xFF20_0000) == 0x8B00_0000;
                            let is_scaled_ldr_64 = (p2 & 0xFFE0_EC00) == 0xF860_6800;
                            if is_sub_or_add_64 && is_scaled_ldr_64 {
                                nep_encrypted_ibr_vm_count += 1;
                                if nep_ibr_sample_vas.len() < 8 {
                                    nep_ibr_sample_vas.push(va);
                                }
                            }
                        }
                    }
                    continue;
                }

                if (ins & 0xFFE0_0C00) == 0x1A80_0000 && idx >= 4 {
                    let mut movk_lsl16_cnt = 0;
                    for back in 1..=5 {
                        if idx >= back {
                            let p_off = (idx - back) * 4;
                            let p_ins = u32::from_le_bytes([
                                code[p_off],
                                code[p_off + 1],
                                code[p_off + 2],
                                code[p_off + 3],
                            ]);
                            if (p_ins & 0xFFE0_0000) == 0x72A0_0000 {
                                movk_lsl16_cnt += 1;
                            }
                        }
                    }
                    if movk_lsl16_cnt >= 2 {
                        ollvm_cff_csel_count += 1;
                        if ollvm_cff_sample_vas.len() < 8 {
                            ollvm_cff_sample_vas.push(va);
                        }
                    }
                }
            }
        }
    }

    let ollvm_datadiv_count = if data.len() <= 16 * 1024 * 1024 {
        count_subslice(&data, b"datadiv_decode") + count_subslice(&data, b"\x00.cd")
    } else {
        count_subslice(&data[..8 * 1024 * 1024], b"datadiv_decode")
            + count_subslice(&data[data.len() - 4 * 1024 * 1024..], b"datadiv_decode")
    };

    let marker_list: &[(&str, &[u8])] = &[
        ("JNI_OnLoad", b"JNI_OnLoad"),
        ("RegisterNatives", b"RegisterNatives"),
        ("ArtMethod", b"ArtMethod"),
        ("DexFile", b"DexFile"),
        ("/proc/self/maps", b"/proc/self/maps"),
        ("ptrace", b"ptrace"),
        ("memfd_create", b"memfd_create"),
        ("inotify_add_watch", b"inotify_add_watch"),
        ("unisec", b"unisec"),
        ("ybuaxz", b"ybuaxz"),
        ("real_syscall", b"real_syscall"),
    ];
    let mut string_markers = Vec::new();
    for &(label, needle) in marker_list {
        let hit = if data.len() <= 24 * 1024 * 1024 {
            contains_subslice(&data, needle)
        } else {
            contains_subslice(&data[..12 * 1024 * 1024], needle)
                || contains_subslice(&data[data.len() - 8 * 1024 * 1024..], needle)
        };
        if hit {
            string_markers.push(label.to_string());
        }
    }

    let mut classifications = Vec::new();
    let rx_seg_count = pt_loads.iter().filter(|s| s.is_exec).count();
    let ret_denom = ret_count.max(1);

    if shstr_xor_0xbb || (rx_seg_count >= 2 && nep_so_unpacker_stub_va.is_some()) {
        classifications.push(format!(
            "NEP_SO_SHELL_PACKED(shstr_xor_0xbb={}, rx_pt_loads={}, entry=0x{:x}, unpacker_va={:?}, obf_exports={})",
            shstr_xor_0xbb, rx_seg_count, entry_va, nep_so_unpacker_stub_va, obfuscated_export_count
        ));
    }
    if protected_so_list.iter().any(|n| n == &file_name) {
        classifications.push("NEP_NTCFG_TARGET_SO(listed_in__ntcfg_.data)".to_string());
    }
    if e_shnum > 0 && sh_zeroed_count > (e_shnum * 3 / 4) {
        classifications.push(format!(
            "NEP_SECTION_HEADERS_WIPED({}/{}_zeroed)",
            sh_zeroed_count, e_shnum
        ));
    }
    if nep_encrypted_ibr_vm_count >= 20 && (nep_encrypted_ibr_vm_count * 100 / ret_denom) >= 5 {
        classifications.push(format!(
            "NEP_NATIVE_STACK_VM_AND_IBR(encrypted_ibr_dispatchers={}, non_plt_br={}, ret={})",
            nep_encrypted_ibr_vm_count, non_plt_br_count, ret_count
        ));
    }
    let has_dense_cff = ollvm_cff_csel_count >= 15
        && ((ollvm_cff_csel_count * 100 / ret_denom) >= 3
            || ollvm_bcf_xy_count >= 4
            || ollvm_datadiv_count > 0);

    if file_name == "libsecsdk.so"
        || (string_markers.iter().any(|s| s == "DexFile") && has_dense_cff)
    {
        classifications.push(format!(
            "YIDUN_DEX_VMP_NATIVE_INTERPRETER(cff_blocks={}, init_array={})",
            ollvm_cff_csel_count, init_array_count
        ));
    }
    if file_name.contains("unisec") {
        classifications.push("NEP_UNISEC_DEX_SHELL_ENGINE".to_string());
    }
    if file_name == "libandroidmainruns.so"
        || (java_export_count >= 30
            && java_exports_sample.iter().filter(|s| s.contains("__")).count() >= 3
            && ollvm_datadiv_count > 0)
    {
        classifications.push(format!(
            "NEP_DEX2C_COMPILED_SO(java_exports={}, reg_save_stubs={}, datadiv={})",
            java_export_count, full_reg_save_stub_count, ollvm_datadiv_count
        ));
    }
    if has_dense_cff {
        classifications.push(format!(
            "OLLVM_CONTROL_FLOW_FLATTENING(cff_state_csels={})",
            ollvm_cff_csel_count
        ));
    }
    if ollvm_bcf_xy_count >= 4 {
        classifications.push(format!(
            "OLLVM_BOGUS_CONTROL_FLOW(xy_predicates={})",
            ollvm_bcf_xy_count
        ));
    }
    if ollvm_datadiv_count > 0 {
        classifications.push(format!(
            "OLLVM_STRING_ENCRYPTION(datadiv_or_cd={})",
            ollvm_datadiv_count
        ));
    }
    if file_name == "libsec-lib.so" {
        classifications.push("NETEASE_EPAY_SECURITY_ANTI_DEBUG_SO(ptrace)".to_string());
    }

    let severity_tier = if classifications.iter().any(|c| {
        c.starts_with("NEP_SO_SHELL_PACKED")
            || c.starts_with("NEP_NATIVE_STACK_VM")
            || c.starts_with("YIDUN_DEX_VMP_NATIVE")
            || c.starts_with("NEP_UNISEC_DEX_SHELL")
    }) {
        "CRITICAL_PACKER_OR_VM"
    } else if classifications.iter().any(|c| {
        c.starts_with("NEP_DEX2C_COMPILED_SO")
            || c.starts_with("OLLVM_CONTROL_FLOW_FLATTENING")
            || c.starts_with("OLLVM_BOGUS_CONTROL_FLOW")
            || c.starts_with("OLLVM_STRING_ENCRYPTION")
    }) {
        "HIGH_DEX2C_OR_OBFUSCATION"
    } else if !classifications.is_empty() {
        "MEDIUM_SECURITY_SDK"
    } else {
        "CLEAN"
    }
    .to_string();

    let sha256_prefix = sha256_hex(&data)[..16].to_string();

    Some(SoScanRecord {
        rel_path,
        file_name,
        size: data.len() as u64,
        sha256_prefix,
        arch,
        is_64bit,
        entry_va,
        sh_num: e_shnum,
        sh_zeroed_count,
        shstr_xor_0xbb,
        has_text_section,
        decoded_sections_sample,
        pt_loads,
        init_array_count,
        export_count,
        import_count,
        java_export_count,
        java_exports_sample,
        obfuscated_export_count,
        non_plt_br_count,
        plt_br_count,
        ret_count,
        svc_count,
        nep_encrypted_ibr_vm_count,
        nep_ibr_sample_vas,
        nep_so_unpacker_stub_va,
        ollvm_cff_csel_count,
        ollvm_cff_sample_vas,
        ollvm_bcf_xy_count,
        ollvm_datadiv_count,
        full_reg_save_stub_count,
        string_markers,
        severity_tier,
        classifications,
    })
}

fn collect_elf_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                collect_elf_files(&p, out);
            } else if let Some(name) = p.file_name().map(|n| n.to_string_lossy()) {
                if name.ends_with(".so") || name.starts_with("libwbsafeedit") {
                    out.push(p);
                }
            }
        }
    }
}

pub fn scan_all_sos(apk_root: &Path, protected_so_list: &[String]) -> Vec<SoScanRecord> {
    let mut paths = Vec::new();
    collect_elf_files(apk_root, &mut paths);
    let mut records = Vec::new();
    for p in paths {
        if let Some(rec) = scan_single_elf(&p, apk_root, protected_so_list) {
            records.push(rec);
        }
    }
    records
}
