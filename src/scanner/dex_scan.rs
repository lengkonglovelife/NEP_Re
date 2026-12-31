//! High-speed DEX Virtualization (DEX VMP), DEX2C, and NEP Shell Stub Scanner.

use crate::util::binary_io::{r_u16, r_u32, read_uleb128};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct VmpMethodHit {
    pub dex_source: String,
    pub class_name: String,
    pub method_name: String,
    pub shorty: String,
    pub inferred_vm_id: Option<i32>,
    pub code_offset: u32,
    pub insns_u16_len: u32,
}

#[derive(Debug, Clone)]
pub struct Dex2cMethodHit {
    pub dex_source: String,
    pub class_name: String,
    pub method_name: String,
    pub shorty: String,
    pub jni_symbol: String,
}

#[derive(Debug, Clone)]
pub struct DexFileSummary {
    pub dex_name: String,
    pub is_hidden_shell_payload: bool,
    pub size_bytes: usize,
    pub dex_version: String,
    pub class_count: u32,
    pub method_count: u32,
    pub total_native_methods: usize,
    pub native_clinit_count: usize,
    pub nop_extracted_count: usize,
    pub shell_classes_count: usize,
    pub shell_obf_helper_classes_count: usize,
    pub vmp_rl_method_count: usize,
    pub dex2c_matched_count: usize,
    pub nep_bridge_classes: Vec<String>,
    pub classifications: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DexScanOverview {
    pub dex_files: Vec<DexFileSummary>,
    pub vmp_methods: Vec<VmpMethodHit>,
    pub dex2c_methods: Vec<Dex2cMethodHit>,
    pub shell_entry_classes: Vec<String>,
}

pub fn demangle_jni_symbol(sym: &str) -> Option<(String, String)> {
    let body = sym.strip_prefix("Java_")?;
    let without_sig = match body.find("__") {
        Some(idx) => &body[..idx],
        None => body,
    };

    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = without_sig.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '_' {
            if i + 1 < chars.len() {
                match chars[i + 1] {
                    '1' => {
                        cur.push('_');
                        i += 2;
                        continue;
                    }
                    '2' => {
                        cur.push(';');
                        i += 2;
                        continue;
                    }
                    '3' => {
                        cur.push('[');
                        i += 2;
                        continue;
                    }
                    '0' if i + 5 < chars.len() => {
                        let hex_s: String = chars[i + 2..i + 6].iter().collect();
                        if let Ok(code) = u16::from_str_radix(&hex_s, 16) {
                            if let Some(ch) = char::from_u32(code as u32) {
                                cur.push(ch);
                                i += 6;
                                continue;
                            }
                        }
                    }
                    _ => {}
                }
            }
            segments.push(std::mem::take(&mut cur));
            i += 1;
        } else {
            cur.push(chars[i]);
            i += 1;
        }
    }
    segments.push(cur);
    if segments.len() < 2 {
        return None;
    }
    let method_name = segments.pop()?;
    let class_desc = format!("L{};", segments.join("/"));
    Some((class_desc, method_name))
}

pub fn scan_single_dex_bytes(
    dex_name: &str,
    is_hidden_shell_payload: bool,
    data: &[u8],
    dex2c_lookup: &[(String, String, String)],
    overview: &mut DexScanOverview,
) -> Option<DexFileSummary> {
    if data.len() < 112 || &data[0..4] != b"dex\n" {
        return None;
    }
    let dex_version = String::from_utf8_lossy(&data[4..7]).into_owned();

    let string_ids_size = r_u32(data, 56)? as usize;
    let string_ids_off = r_u32(data, 60)? as usize;
    let type_ids_size = r_u32(data, 64)? as usize;
    let type_ids_off = r_u32(data, 68)? as usize;
    let proto_ids_size = r_u32(data, 72)? as usize;
    let proto_ids_off = r_u32(data, 76)? as usize;
    let method_ids_size = r_u32(data, 88)? as usize;
    let method_ids_off = r_u32(data, 92)? as usize;
    let class_defs_size = r_u32(data, 96)? as usize;
    let class_defs_off = r_u32(data, 100)? as usize;

    let mut strings = Vec::with_capacity(string_ids_size.min(200_000));
    for i in 0..string_ids_size {
        let soff = r_u32(data, string_ids_off + i * 4).unwrap_or(0) as usize;
        if let Some((_, p)) = read_uleb128(data, soff) {
            if let Some(rem) = data.get(p..) {
                let nul = rem.iter().position(|&b| b == 0).unwrap_or(0);
                strings.push(String::from_utf8_lossy(&rem[..nul]).into_owned());
            } else {
                strings.push(String::new());
            }
        } else {
            strings.push(String::new());
        }
    }

    let mut types = Vec::with_capacity(type_ids_size.min(100_000));
    for i in 0..type_ids_size {
        let idx = r_u32(data, type_ids_off + i * 4).unwrap_or(0) as usize;
        types.push(strings.get(idx).cloned().unwrap_or_default());
    }

    let mut protos = Vec::with_capacity(proto_ids_size.min(100_000));
    for i in 0..proto_ids_size {
        let sidx = r_u32(data, proto_ids_off + i * 12).unwrap_or(0) as usize;
        protos.push(strings.get(sidx).cloned().unwrap_or_default());
    }

    let mut methods: Vec<(u16, u16, u32)> = Vec::with_capacity(method_ids_size.min(200_000));
    let mut rl_method_ids: HashSet<u16> = HashSet::new();
    for i in 0..method_ids_size {
        let off = method_ids_off + i * 8;
        let cidx = r_u16(data, off).unwrap_or(0);
        let pidx = r_u16(data, off + 2).unwrap_or(0);
        let nidx = r_u32(data, off + 4).unwrap_or(0);
        let cname = types.get(cidx as usize).map(|s| s.as_str()).unwrap_or("");
        let mname = strings.get(nidx as usize).map(|s| s.as_str()).unwrap_or("");
        if cname.contains("sdkwrapper/Utils") && mname == "rL" && i <= u16::MAX as usize {
            rl_method_ids.insert(i as u16);
        }
        methods.push((cidx, pidx, nidx));
    }

    let mut total_native_methods = 0usize;
    let mut native_clinit_count = 0usize;
    let mut nop_extracted_count = 0usize;
    let mut shell_classes_count = 0usize;
    let mut shell_obf_helper_classes_count = 0usize;
    let mut vmp_rl_method_count = 0usize;
    let mut dex2c_matched_count = 0usize;
    let mut nep_bridge_classes = Vec::new();

    for i in 0..class_defs_size {
        let coff = class_defs_off + i * 32;
        let cidx = match r_u32(data, coff) {
            Some(v) => v as usize,
            None => break,
        };
        let cdoff = r_u32(data, coff + 24).unwrap_or(0) as usize;
        let cname = types.get(cidx).map(|s| s.as_str()).unwrap_or("");

        if cname.starts_with("Lcom/netease/android/protect/") {
            shell_classes_count += 1;
            overview
                .shell_entry_classes
                .push(format!("{}::{}", dex_name, cname));
        } else if cname.starts_with("LIOoOo00o0II/") {
            shell_obf_helper_classes_count += 1;
        }

        if cname == "Lcom/netease/nep/Tools;"
            || cname == "Lcom/netease/nis/sdkwrapper/Utils;"
            || cname == "Lcom/netease/ybuax/Flagclass;"
            || cname == "Lcom/netease/epay/brick/seclib/Reh;"
        {
            nep_bridge_classes.push(cname.to_string());
        }

        if cdoff == 0 || cdoff >= data.len() {
            continue;
        }

        let mut p = cdoff;
        let sf = match read_uleb128(data, p) {
            Some((v, np)) => {
                p = np;
                v
            }
            None => continue,
        };
        let inf = match read_uleb128(data, p) {
            Some((v, np)) => {
                p = np;
                v
            }
            None => continue,
        };
        let dm = match read_uleb128(data, p) {
            Some((v, np)) => {
                p = np;
                v
            }
            None => continue,
        };
        let vm = match read_uleb128(data, p) {
            Some((v, np)) => {
                p = np;
                v
            }
            None => continue,
        };

        let mut ok = true;
        for _ in 0..(sf + inf) {
            if let Some((_, np1)) = read_uleb128(data, p) {
                if let Some((_, np2)) = read_uleb128(data, np1) {
                    p = np2;
                } else {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }

        for count in [dm, vm] {
            let mut mid = 0usize;
            for _ in 0..count {
                let (diff, np1) = match read_uleb128(data, p) {
                    Some(x) => x,
                    None => break,
                };
                let (mflags, np2) = match read_uleb128(data, np1) {
                    Some(x) => x,
                    None => break,
                };
                let (code_off, np3) = match read_uleb128(data, np2) {
                    Some(x) => x,
                    None => break,
                };
                p = np3;
                mid += diff as usize;

                let (_, pidx, nidx) = match methods.get(mid) {
                    Some(&m) => m,
                    None => continue,
                };
                let mname = strings.get(nidx as usize).map(|s| s.as_str()).unwrap_or("");
                let shorty = protos.get(pidx as usize).map(|s| s.as_str()).unwrap_or("");

                if (mflags & 0x0100) != 0 {
                    total_native_methods += 1;
                    if mname == "<clinit>" {
                        native_clinit_count += 1;
                    }
                    if let Some((_, _, jni_sym)) = dex2c_lookup
                        .iter()
                        .find(|(dc, dm_name, _)| dc == cname && dm_name == mname)
                    {
                        dex2c_matched_count += 1;
                        overview.dex2c_methods.push(Dex2cMethodHit {
                            dex_source: dex_name.to_string(),
                            class_name: cname.to_string(),
                            method_name: mname.to_string(),
                            shorty: shorty.to_string(),
                            jni_symbol: jni_sym.clone(),
                        });
                    }
                } else if code_off > 0 {
                    let co = code_off as usize;
                    if let Some(insns_sz) = r_u32(data, co + 12) {
                        let isz = insns_sz as usize;
                        let byte_start = co + 16;
                        let byte_end = byte_start.saturating_add(isz.saturating_mul(2));
                        if let Some(ins_bytes) = data.get(byte_start..byte_end) {
                            if isz >= 4
                                && ins_bytes[..ins_bytes.len().min(32)].iter().all(|&b| b == 0)
                            {
                                nop_extracted_count += 1;
                            }

                            if !rl_method_ids.is_empty() && isz >= 3 {
                                let mut hit_rl = false;
                                let mut recent_const: Option<i32> = None;
                                let mut locked_rl_id: Option<i32> = None;
                                let mut saw_new_array = false;
                                let mut k = 0usize;
                                while k < isz {
                                    let w0 = u16::from_le_bytes([
                                        ins_bytes[k * 2],
                                        ins_bytes[k * 2 + 1],
                                    ]);
                                    let op = (w0 & 0xFF) as u8;
                                    match op {
                                        0x23 => {
                                            // `new-array vA, vB, [Ljava/lang/Object;` (2 u16s)
                                            saw_new_array = true;
                                            recent_const = None;
                                            k += 2;
                                        }
                                        0x12 => {
                                            let imm4 = ((w0 >> 12) as i8) << 4 >> 4;
                                            recent_const = Some(imm4 as i32);
                                            k += 1;
                                        }
                                        0x13 if k + 1 < isz => {
                                            let imm16 = u16::from_le_bytes([
                                                ins_bytes[(k + 1) * 2],
                                                ins_bytes[(k + 1) * 2 + 1],
                                            ]) as i16;
                                            recent_const = Some(imm16 as i32);
                                            k += 2;
                                        }
                                        0x14 if k + 2 < isz => {
                                            let lo = u16::from_le_bytes([
                                                ins_bytes[(k + 1) * 2],
                                                ins_bytes[(k + 1) * 2 + 1],
                                            ]) as u32;
                                            let hi = u16::from_le_bytes([
                                                ins_bytes[(k + 2) * 2],
                                                ins_bytes[(k + 2) * 2 + 1],
                                            ]) as u32;
                                            recent_const = Some(((hi << 16) | lo) as i32);
                                            k += 3;
                                        }
                                        0x18 if k + 4 < isz => {
                                            // `const-wide` (5 u16s)
                                            k += 5;
                                        }
                                        0x4d => {
                                            // `aput-object` (2 u16s)
                                            k += 2;
                                        }
                                        0x71 if k + 2 < isz => {
                                            let callee = u16::from_le_bytes([
                                                ins_bytes[(k + 1) * 2],
                                                ins_bytes[(k + 1) * 2 + 1],
                                            ]);
                                            if rl_method_ids.contains(&callee) {
                                                hit_rl = true;
                                                if locked_rl_id.is_none() {
                                                    locked_rl_id = recent_const;
                                                }
                                                break;
                                            } else if saw_new_array && locked_rl_id.is_none() {
                                                // First `Integer.valueOf(rl_id)` call right after `new-array`!
                                                locked_rl_id = recent_const;
                                            }
                                            k += 3;
                                        }
                                        _ => {
                                            k += 1;
                                        }
                                    }
                                }
                                let last_const_int = locked_rl_id.or(recent_const);
                                if hit_rl {
                                    vmp_rl_method_count += 1;
                                    overview.vmp_methods.push(VmpMethodHit {
                                        dex_source: dex_name.to_string(),
                                        class_name: cname.to_string(),
                                        method_name: mname.to_string(),
                                        shorty: shorty.to_string(),
                                        inferred_vm_id: last_const_int,
                                        code_offset: code_off,
                                        insns_u16_len: insns_sz,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut classifications = Vec::new();
    if is_hidden_shell_payload {
        classifications.push(
            "NEP_ENCRYPTED_PRIMARY_DEX_PAYLOAD(decrypted_from_assets/_ntcfgss.dat)".to_string(),
        );
    }
    if shell_classes_count > 0 || shell_obf_helper_classes_count > 0 {
        classifications.push(format!(
            "NEP_DEX_SHELL_BOOTSTRAP(protect_classes={}, obf_IO0_helpers={})",
            shell_classes_count, shell_obf_helper_classes_count
        ));
    }
    if vmp_rl_method_count > 0 {
        classifications.push(format!(
            "YIDUN_DEX_VMP_VIRTUALIZED(Utils.rL_methods={})",
            vmp_rl_method_count
        ));
    }
    if dex2c_matched_count > 0 {
        classifications.push(format!(
            "NEP_DEX2C_NATIVE_CONVERTED(libandroidmainruns_methods={})",
            dex2c_matched_count
        ));
    }
    if native_clinit_count > 0 {
        classifications.push(format!("DEX_VMP_NATIVE_CLINIT(count={})", native_clinit_count));
    }
    if !nep_bridge_classes.is_empty() {
        classifications.push(format!(
            "NEP_SECURITY_JNI_BRIDGES({})",
            nep_bridge_classes.join(",")
        ));
    }

    Some(DexFileSummary {
        dex_name: dex_name.to_string(),
        is_hidden_shell_payload,
        size_bytes: data.len(),
        dex_version,
        class_count: class_defs_size as u32,
        method_count: method_ids_size as u32,
        total_native_methods,
        native_clinit_count,
        nop_extracted_count,
        shell_classes_count,
        shell_obf_helper_classes_count,
        vmp_rl_method_count,
        dex2c_matched_count,
        nep_bridge_classes,
        classifications,
    })
}

pub fn collect_dex2c_jni_symbols(apk_root: &Path) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let amr_path = apk_root
        .join("lib")
        .join("arm64-v8a")
        .join("libandroidmainruns.so");
    let data = match fs::read(&amr_path) {
        Ok(d) => d,
        Err(_) => return out,
    };

    let mut seen = HashSet::new();
    let needle = b"Java_";
    let mut i = 0usize;
    while i + 8 < data.len() {
        if &data[i..i + 5] == needle {
            let mut end = i + 5;
            while end < data.len()
                && (data[end].is_ascii_alphanumeric() || data[end] == b'_')
            {
                end += 1;
            }
            if end > i + 8 {
                let sym = String::from_utf8_lossy(&data[i..end]).into_owned();
                if seen.insert(sym.clone()) {
                    if let Some((cdesc, mname)) = demangle_jni_symbol(&sym) {
                        out.push((cdesc, mname, sym));
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

pub fn scan_all_dexes(
    apk_root: &Path,
    decrypted_hidden_dex: Option<&(String, Vec<u8>)>,
) -> DexScanOverview {
    let mut overview = DexScanOverview::default();
    let dex2c_lookup = collect_dex2c_jni_symbols(apk_root);

    if let Ok(rd) = fs::read_dir(apk_root) {
        let mut dex_paths: Vec<_> = rd
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .map(|ext| ext.eq_ignore_ascii_case("dex"))
                        .unwrap_or(false)
            })
            .collect();
        dex_paths.sort();

        for dp in dex_paths {
            let fname = dp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Ok(bytes) = fs::read(&dp) {
                if let Some(sum) =
                    scan_single_dex_bytes(&fname, false, &bytes, &dex2c_lookup, &mut overview)
                {
                    overview.dex_files.push(sum);
                }
            }
        }
    }

    if let Some((rel_name, dec_bytes)) = decrypted_hidden_dex {
        let label = format!("{}(decrypted_in_mem)", rel_name);
        if let Some(sum) =
            scan_single_dex_bytes(&label, true, dec_bytes, &dex2c_lookup, &mut overview)
        {
            overview.dex_files.push(sum);
        }
    }

    overview
}
