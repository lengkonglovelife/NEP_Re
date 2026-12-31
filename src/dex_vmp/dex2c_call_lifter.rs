//! NEP `DEX2C` (`libandroidmainruns.so`) Self-Keyed XOR String Pool Decryptor &
//! Centralized Runtime JNI Bridge Call-Chain Lifter.
//!
//! Empirical Findings (`libandroidmainruns.so` AArch64):
//! 1. Every string literal in `.data` (`0x24d000..0x25a000`) is XORed across all `N + 1` bytes
//!    (including the trailing C NUL `'\0'`) with a per-string 1-byte `key`, so `enc[N] == key`!
//!    (Note: if an interior plaintext char equals `key`, `enc[i] == 0x00`, followed by non-zero
//!    bytes up to `enc[N] == key`, then aligned `0x00` padding).
//! 2. DEX2C compiled native methods invoke centralized runtime bridge helpers (`0x1b4000..0x1b8000`)
//!    passing `ADRP + ADD` descriptor addresses in `x1..x5`, as well as direct `JNINativeInterface`
//!    vtable slots (`ldr xFn, [xTable, #off]; blr xFn`).

use crate::dex_vmp::dex2c_mapper::Dex2cResolvedBinding;
use crate::nep_vm::decision_tree::ElfVaMapper;
use crate::util::binary_io::r_u32;
use crate::util::json_fmt::jstr;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct Dex2cCallSite {
    pub call_va: u64,
    pub kind: String,
    pub target_summary: String,
}

#[derive(Debug, Clone)]
pub struct Dex2cDecompiledMethod {
    pub class_name: String,
    pub method_name: String,
    pub shorty: String,
    pub jni_symbol: String,
    pub native_va: u64,
    pub native_size: u64,
    pub decrypted_literals: Vec<(u64, String)>,
    pub call_chain: Vec<Dex2cCallSite>,
}

fn jni_vtable_api_name(byte_offset: u64) -> Option<&'static str> {
    match byte_offset / 8 {
        4 => Some("GetVersion"),
        5 => Some("DefineClass"),
        6 => Some("FindClass"),
        7 => Some("FromReflectedMethod"),
        8 => Some("FromReflectedField"),
        9 => Some("ToReflectedMethod"),
        10 => Some("GetSuperclass"),
        11 => Some("IsAssignableFrom"),
        13 => Some("Throw"),
        14 => Some("ThrowNew"),
        15 => Some("ExceptionOccurred"),
        16 => Some("ExceptionDescribe"),
        17 => Some("ExceptionClear"),
        19 => Some("PushLocalFrame"),
        20 => Some("PopLocalFrame"),
        21 => Some("NewGlobalRef"),
        22 => Some("DeleteGlobalRef"),
        23 => Some("DeleteLocalRef"),
        24 => Some("IsSameObject"),
        25 => Some("NewLocalRef"),
        27 => Some("AllocObject"),
        28..=30 => Some("NewObject"),
        31 => Some("GetObjectClass"),
        32 => Some("IsInstanceOf"),
        33 => Some("GetMethodID"),
        34..=63 => Some("CallInstanceMethod"),
        64..=93 => Some("CallNonvirtualMethod"),
        94 => Some("GetFieldID"),
        95..=103 => Some("GetInstanceField"),
        104..=112 => Some("SetInstanceField"),
        113 => Some("GetStaticMethodID"),
        114..=143 => Some("CallStaticMethod"),
        144 => Some("GetStaticFieldID"),
        145..=153 => Some("GetStaticField"),
        154..=162 => Some("SetStaticField"),
        163 => Some("NewString"),
        164 => Some("GetStringLength"),
        165 => Some("GetStringChars"),
        166 => Some("ReleaseStringChars"),
        167 => Some("NewStringUTF"),
        168 => Some("GetStringUTFLength"),
        169 => Some("GetStringUTFChars"),
        170 => Some("ReleaseStringUTFChars"),
        171 => Some("GetArrayLength"),
        172 => Some("NewObjectArray"),
        173 => Some("GetObjectArrayElement"),
        174 => Some("SetObjectArrayElement"),
        175..=182 => Some("NewPrimitiveArray"),
        183..=190 => Some("GetPrimitiveArrayElements"),
        191..=198 => Some("ReleasePrimitiveArrayElements"),
        199..=206 => Some("GetPrimitiveArrayRegion"),
        207..=214 => Some("SetPrimitiveArrayRegion"),
        215 => Some("RegisterNatives"),
        217 => Some("MonitorEnter"),
        218 => Some("MonitorExit"),
        219 => Some("GetJavaVM"),
        228 => Some("ExceptionCheck"),
        _ => None,
    }
}

/// Decodes a self-keyed single-byte XOR C-string at `va` inside `libandroidmainruns.so` RW `.data`.
pub fn try_decode_dex2c_xor_string(raw: &[u8], mapper: &ElfVaMapper<'_>, va: u64) -> Option<String> {
    let off = mapper.va_to_off(va)?;
    if off + 2 >= raw.len() {
        return None;
    }
    let max_scan = (raw.len() - off).min(260);
    let slice = &raw[off..off + max_scan];

    // Also allow already-plaintext ASCII C-strings (if >= 3 printable chars ending in `\0`)
    let mut plain_end = 0usize;
    while plain_end < slice.len() && (0x20..=0x7E).contains(&slice[plain_end]) {
        plain_end += 1;
    }
    let mut best_decoded: Option<String> = None;

    // Test candidate trailing XOR key positions `end` (`1..max_scan - 1`) where `slice[end] != 0`
    // and `slice[end + 1] == 0` (start of post-NUL zero padding).
    for end in 1..max_scan.saturating_sub(1) {
        let key = slice[end];
        if key == 0 || slice[end + 1] != 0 {
            continue;
        }
        // Check that padding up to next 4-byte boundary (if > 1B left) is zero
        let abs_after = off + end + 1;
        let pad_check_end = ((abs_after + 3) & !3).min(off + max_scan);
        if !raw[abs_after..pad_check_end].iter().all(|&b| b == 0) {
            continue;
        }

        let mut ok = true;
        let mut decoded = Vec::with_capacity(end);
        for &b in &slice[..end] {
            let ch = b ^ key;
            if !(0x20..=0x7E).contains(&ch) {
                ok = false;
                break;
            }
            decoded.push(ch);
        }
        if ok && !decoded.is_empty() {
            let s = String::from_utf8_lossy(&decoded).into_owned();
            // Once we hit an authentic 4-byte aligned NUL boundary (or >=2 trailing NULs), stop immediately
            // so we never swallow the next adjacent 4-byte-aligned string in the pool!
            let two_nuls = end + 2 < slice.len() && slice[end + 2] == 0;
            if ((abs_after + 1) & 3) == 0 || (abs_after & 3) == 0 || two_nuls {
                return Some(s);
            }
            if best_decoded.is_none() {
                best_decoded = Some(s);
            }
        }
    }

    if best_decoded.is_some() {
        return best_decoded;
    }
    if plain_end >= 3 && plain_end < slice.len() && slice[plain_end] == 0 {
        return Some(String::from_utf8_lossy(&slice[..plain_end]).into_owned());
    }
    None
}

pub fn lift_dex2c_call_chains(
    so_raw: &[u8],
    bindings: &[Dex2cResolvedBinding],
) -> Vec<Dex2cDecompiledMethod> {
    let mapper = match ElfVaMapper::parse(so_raw) {
        Some(m) => m,
        None => return Vec::new(),
    };
    // Identify RW `.data` VA range (`PT_LOAD` index >= 1)
    let rw_min_va = mapper.loads.get(1).map(|l| l.1).unwrap_or(0x230000);
    let rw_max_va = mapper
        .loads
        .last()
        .map(|l| l.1 + l.2)
        .unwrap_or(0x270000);

    let mut string_cache: BTreeMap<u64, Option<String>> = BTreeMap::new();
    let mut out = Vec::with_capacity(bindings.len());

    for b in bindings {
        let foff = match mapper.va_to_off(b.native_va) {
            Some(o) => o,
            None => continue,
        };
        let byte_len = (b.native_size as usize).clamp(16, 0x20000);
        let end_off = (foff + byte_len).min(so_raw.len());
        let n_ins = (end_off - foff) / 4;

        let mut reg_va = [0u64; 32];
        let mut reg_vtable_off = [None::<u64>; 32];
        let mut literals_map: BTreeMap<u64, String> = BTreeMap::new();
        let mut call_chain: Vec<Dex2cCallSite> = Vec::new();

        for i in 0..n_ins {
            let ins = r_u32(so_raw, foff + i * 4).unwrap_or(0);
            let pc = b.native_va + (i * 4) as u64;

            if (ins & 0x9F00_0000) == 0x9000_0000 {
                // `ADRP Xd, #page`
                let rd = (ins & 0x1F) as usize;
                let immlo = ((ins >> 29) & 3) as i64;
                let immhi = ((ins >> 5) & 0x7FFFF) as i64;
                let mut pg = (immhi << 2) | immlo;
                if (pg & (1 << 20)) != 0 {
                    pg -= 1 << 21;
                }
                reg_va[rd] = ((pc & !0xFFF) as i64 + (pg << 12)) as u64;
                reg_vtable_off[rd] = None;
            } else if (ins & 0xFFC0_0000) == 0x9100_0000 {
                // `ADD Xd, Xn, #imm12`
                let rd = (ins & 0x1F) as usize;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let imm12 = ((ins >> 10) & 0xFFF) as u64;
                let sh = if ((ins >> 22) & 1) != 0 { 12 } else { 0 };
                let target = reg_va[rn].wrapping_add(imm12 << sh);
                reg_va[rd] = target;
                reg_vtable_off[rd] = None;

                if target >= rw_min_va && target < rw_max_va {
                    let dec_opt = string_cache
                        .entry(target)
                        .or_insert_with(|| try_decode_dex2c_xor_string(so_raw, &mapper, target))
                        .clone();
                    if let Some(s) = dec_opt {
                        literals_map.entry(target).or_insert(s);
                    }
                }
            } else if (ins & 0xFFE0_FFE0) == 0xAA00_03E0 {
                // `MOV Xd, Xm`
                let rd = (ins & 0x1F) as usize;
                let rm = ((ins >> 16) & 0x1F) as usize;
                if rd < 31 && rm < 31 {
                    reg_va[rd] = reg_va[rm];
                    reg_vtable_off[rd] = reg_vtable_off[rm];
                }
            } else if (ins & 0xFFC0_0000) == 0xF940_0000 {
                // `LDR Xt, [Xn, #uimm12*8]` -> potential `JNINativeInterface` vtable function load!
                let rt = (ins & 0x1F) as usize;
                let imm_bytes = (((ins >> 10) & 0xFFF) as u64) * 8;
                reg_va[rt] = 0;
                reg_vtable_off[rt] = if (32..=1900).contains(&imm_bytes) {
                    Some(imm_bytes)
                } else {
                    None
                };
            } else if (ins & 0xFFFF_FC1F) == 0xD63F_0000 {
                // `BLR Xn` -> Direct `JNIEnv` vtable call
                let rn = ((ins >> 5) & 0x1F) as usize;
                if let Some(voff) = reg_vtable_off[rn] {
                    if let Some(api) = jni_vtable_api_name(voff) {
                        if api != "NewLocalRef" && api != "DeleteLocalRef" {
                            call_chain.push(Dex2cCallSite {
                                call_va: pc,
                                kind: "JNIEnv_Vtable".into(),
                                target_summary: format!("env->{}(/* vtable+0x{:x} */)", api, voff),
                            });
                        }
                    }
                }
                reg_va[0] = 0;
            } else if (ins & 0xFC00_0000) == 0x9400_0000 {
                // `BL #helper_va` -> Centralized DEX2C runtime reflection helper!
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let callee_va = ((pc as i64) + imm * 4) as u64;

                // Collect any decrypted string arguments currently sitting in `x1..=x5`
                let mut arg_strs: Vec<(usize, String)> = Vec::new();
                for r in 1..=5 {
                    let ava = reg_va[r];
                    if let Some(Some(s)) = string_cache.get(&ava) {
                        arg_strs.push((r, s.clone()));
                    }
                }

                if !arg_strs.is_empty() {
                    let formatted = if arg_strs.len() >= 3 {
                        format!(
                            "{}.{}{}",
                            arg_strs[0].1.replace('/', "."),
                            arg_strs[1].1,
                            arg_strs[2].1
                        )
                    } else if arg_strs.len() == 2 {
                        format!("{}::{}", arg_strs[0].1.replace('/', "."), arg_strs[1].1)
                    } else {
                        arg_strs[0].1.clone()
                    };
                    let helper_kind = match callee_va {
                        0x1b6e20 => "DEX2C_CallStatic",
                        0x1b5ac8 => "DEX2C_CallInstance",
                        _ => "DEX2C_BridgeHelper",
                    };
                    call_chain.push(Dex2cCallSite {
                        call_va: pc,
                        kind: format!("{}(0x{:x})", helper_kind, callee_va),
                        target_summary: formatted,
                    });
                }

                // Clear caller-saved argument registers `x0..x7` after `BL`
                for r in 0..8 {
                    reg_va[r] = 0;
                    reg_vtable_off[r] = None;
                }
            }
        }

        out.push(Dex2cDecompiledMethod {
            class_name: b.class_name.clone(),
            method_name: b.method_name.clone(),
            shorty: b.shorty.clone(),
            jni_symbol: b.jni_symbol.clone(),
            native_va: b.native_va,
            native_size: b.native_size,
            decrypted_literals: literals_map.into_iter().collect(),
            call_chain,
        });
    }

    out
}

pub fn format_dex2c_call_graph_json(methods: &[Dex2cDecompiledMethod]) -> String {
    let mut s = String::from("[\n");
    for (i, m) in methods.iter().enumerate() {
        let lits: Vec<String> = m
            .decrypted_literals
            .iter()
            .map(|(va, txt)| format!("{{\"va\":\"0x{:x}\",\"str\":{}}}", va, jstr(txt)))
            .collect();
        let calls: Vec<String> = m
            .call_chain
            .iter()
            .map(|c| {
                format!(
                    "{{\"va\":\"0x{:x}\",\"kind\":{},\"target\":{}}}",
                    c.call_va,
                    jstr(&c.kind),
                    jstr(&c.target_summary)
                )
            })
            .collect();
        s.push_str(&format!(
            "  {{\"class\":{},\"method\":{},\"shorty\":{},\"jni_symbol\":{},\"native_va\":\"0x{:x}\",\"native_size\":{},\"decrypted_literals\":[{}],\"java_call_chain\":[{}]}}",
            jstr(&m.class_name),
            jstr(&m.method_name),
            jstr(&m.shorty),
            jstr(&m.jni_symbol),
            m.native_va,
            m.native_size,
            lits.join(","),
            calls.join(",")
        ));
        if i + 1 < methods.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("]\n");
    s
}

pub fn emit_dex2c_decompiled_bodies_c(methods: &[Dex2cDecompiledMethod]) -> String {
    let mut c = String::with_capacity(32768);
    c.push_str("/* ============================================================================ *\n");
    c.push_str(" * NEP DEX2C (`libandroidmainruns.so`) De-obfuscated Java Reflection Call Bodies*\n");
    c.push_str(" * ============================================================================ */\n\n");
    c.push_str("#include <jni.h>\n\n");

    for m in methods {
        c.push_str(&format!(
            "/* Java: {}->{} (shorty={}) @ Native VA 0x{:x} ({} B) */\n",
            m.class_name, m.method_name, m.shorty, m.native_va, m.native_size
        ));
        c.push_str(&format!("void /*JNI*/ {}(JNIEnv *env, jobject self_or_cls)\n{{\n", m.jni_symbol));
        if !m.decrypted_literals.is_empty() {
            c.push_str("    /* Decrypted XOR String Pool Literals:\n");
            for (va, lit) in &m.decrypted_literals {
                c.push_str(&format!("     *   [0x{:06x}] {:?}\n", va, lit));
            }
            c.push_str("     */\n");
        }
        if m.call_chain.is_empty() {
            c.push_str("    /* Pure arithmetic / local JNI body (no external reflection helper calls) */\n");
        } else {
            for cs in &m.call_chain {
                c.push_str(&format!(
                    "    /* @ 0x{:06x} [{}] */ {};\n",
                    cs.call_va, cs.kind, cs.target_summary
                ));
            }
        }
        c.push_str("}\n\n");
    }
    c
}
