//! NEP `DEX2C` (`isDex2c: true`) Symbol & Native Function Mapper (`libandroidmainruns.so`).
//! Pairs `_ntcfgss_recovered.dex` native methods with their compiled AArch64 `Java_*` exports
//! inside `libandroidmainruns.so`, computing exact function VAs, byte sizes, and OLLVM CFF
//! state-block density to produce `dex2c_method_map.json` and C signature/body summaries.

use crate::scanner::dex_scan::{demangle_jni_symbol, Dex2cMethodHit};
use crate::util::binary_io::{r_u16, r_u32, r_u64};
use crate::util::json_fmt::jstr;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Dex2cResolvedBinding {
    pub class_name: String,
    pub method_name: String,
    pub shorty: String,
    pub jni_symbol: String,
    pub native_va: u64,
    pub native_size: u64,
    pub cff_csel_blocks: usize,
}

pub fn map_dex2c_methods_to_native_so(
    dex2c_hits: &[Dex2cMethodHit],
    so_raw: &[u8],
) -> Vec<Dex2cResolvedBinding> {
    if so_raw.len() < 64 || &so_raw[0..4] != b"\x7fELF" || so_raw[4] != 2 {
        return Vec::new();
    }
    let e_phoff = match r_u64(so_raw, 32) {
        Some(v) => v as usize,
        None => return Vec::new(),
    };
    let e_shoff = r_u64(so_raw, 40).unwrap_or(0) as usize;
    let phent = r_u16(so_raw, 54).unwrap_or(0) as usize;
    let phnum = r_u16(so_raw, 56).unwrap_or(0) as usize;
    let shent = r_u16(so_raw, 58).unwrap_or(0) as usize;
    let shnum = r_u16(so_raw, 60).unwrap_or(0) as usize;

    let mut loads = Vec::new();
    for i in 0..phnum {
        let off = e_phoff + i * phent;
        if off + phent <= so_raw.len() && r_u32(so_raw, off) == Some(1) {
            if let (Some(po), Some(pv), Some(pfs)) = (
                r_u64(so_raw, off + 8),
                r_u64(so_raw, off + 16),
                r_u64(so_raw, off + 32),
            ) {
                loads.push((po, pv, pfs));
            }
        }
    }
    let va_to_off = |va: u64| -> Option<usize> {
        for &(po, pv, pfs) in &loads {
            if va >= pv && va < pv + pfs {
                let fo = (po + (va - pv)) as usize;
                if fo < so_raw.len() {
                    return Some(fo);
                }
            }
        }
        None
    };

    // Index all `Java_*` exports in `.dynsym` by both exact symbol and demangled `(class, method)`
    let mut exact_sym_map: HashMap<String, (u64, u64)> = HashMap::new();
    let mut cls_mth_map: HashMap<(String, String), (String, u64, u64)> = HashMap::new();

    for i in 0..shnum {
        let soff = e_shoff + i * shent;
        if soff + shent > so_raw.len() {
            break;
        }
        if r_u32(so_raw, soff + 4) == Some(11) {
            // SHT_DYNSYM
            let sym_off = r_u64(so_raw, soff + 24).unwrap_or(0) as usize;
            let sym_sz = r_u64(so_raw, soff + 32).unwrap_or(0) as usize;
            let link = r_u32(so_raw, soff + 40).unwrap_or(0) as usize;
            if link >= shnum {
                break;
            }
            let str_hdr = e_shoff + link * shent;
            let str_off = r_u64(so_raw, str_hdr + 24).unwrap_or(0) as usize;
            let str_sz = r_u64(so_raw, str_hdr + 32).unwrap_or(0) as usize;
            if str_off + str_sz > so_raw.len() {
                break;
            }
            let dynstr = &so_raw[str_off..str_off + str_sz];

            let cnt = sym_sz / 24;
            for k in 1..cnt {
                let sp = sym_off + k * 24;
                if sp + 24 > so_raw.len() {
                    break;
                }
                let st_name = r_u32(so_raw, sp).unwrap_or(0) as usize;
                let st_shndx = r_u16(so_raw, sp + 6).unwrap_or(0);
                let st_val = r_u64(so_raw, sp + 8).unwrap_or(0);
                let st_size = r_u64(so_raw, sp + 16).unwrap_or(0);
                if st_shndx != 0 && st_val > 0 && st_name < dynstr.len() {
                    let rem = &dynstr[st_name..];
                    let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
                    let sym = String::from_utf8_lossy(&rem[..nul]).into_owned();
                    if sym.starts_with("Java_") {
                        exact_sym_map.insert(sym.clone(), (st_val, st_size));
                        if let Some((cls_desc, mth)) = demangle_jni_symbol(&sym) {
                            cls_mth_map.insert((cls_desc, mth), (sym, st_val, st_size));
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for hit in dex2c_hits {
        let resolved = if let Some(&(va, sz)) = exact_sym_map.get(&hit.jni_symbol) {
            Some((hit.jni_symbol.clone(), va, sz))
        } else {
            cls_mth_map
                .get(&(hit.class_name.clone(), hit.method_name.clone()))
                .cloned()
        };

        if let Some((real_sym, va, sz)) = resolved {
            // Count CSEL flattened state dispatchers inside this compiled DEX2C function
            let mut csel_cnt = 0usize;
            if let Some(foff) = va_to_off(va) {
                let end = foff.saturating_add((sz as usize).min(0x20000)).min(so_raw.len());
                let mut p = foff;
                while p + 4 <= end {
                    let ins = r_u32(so_raw, p).unwrap_or(0);
                    if (ins & 0x7FE0_0C00) == 0x1A80_0000 {
                        csel_cnt += 1;
                    }
                    p += 4;
                }
            }
            out.push(Dex2cResolvedBinding {
                class_name: hit.class_name.clone(),
                method_name: hit.method_name.clone(),
                shorty: hit.shorty.clone(),
                jni_symbol: real_sym,
                native_va: va,
                native_size: sz,
                cff_csel_blocks: csel_cnt,
            });
        }
    }
    out
}

pub fn format_dex2c_bindings_json(bindings: &[Dex2cResolvedBinding]) -> String {
    let mut s = String::from("[\n");
    for (i, b) in bindings.iter().enumerate() {
        s.push_str(&format!(
            "  {{\"class\":{},\"method\":{},\"shorty\":{},\"jni_symbol\":{},\"native_va\":\"0x{:x}\",\"native_size\":{},\"ollvm_csel_count\":{}}}",
            jstr(&b.class_name),
            jstr(&b.method_name),
            jstr(&b.shorty),
            jstr(&b.jni_symbol),
            b.native_va,
            b.native_size,
            b.cff_csel_blocks
        ));
        if i + 1 < bindings.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("]\n");
    s
}

pub fn emit_dex2c_summary_c(bindings: &[Dex2cResolvedBinding]) -> String {
    let mut c = String::with_capacity(16384);
    c.push_str("/* ============================================================================ *\n");
    c.push_str(" * NEP DEX2C (`libandroidmainruns.so`) Recovered JNI Method Bindings            *\n");
    c.push_str(" * ============================================================================ */\n\n");
    c.push_str("#include <jni.h>\n#include <stdint.h>\n\n");

    for b in bindings {
        let ret_ty = match b.shorty.chars().next().unwrap_or('V') {
            'V' => "void",
            'Z' => "jboolean",
            'B' => "jbyte",
            'C' => "jchar",
            'S' => "jshort",
            'I' => "jint",
            'J' => "jlong",
            'F' => "jfloat",
            'D' => "jdouble",
            _ => "jobject",
        };
        c.push_str(&format!(
            "/* Java: {}->{} (shorty={}) | Native VA: 0x{:x} ({} B, OLLVM CSEL blocks={}) */\n",
            b.class_name, b.method_name, b.shorty, b.native_va, b.native_size, b.cff_csel_blocks
        ));
        c.push_str(&format!(
            "JNIEXPORT {} JNICALL {}(JNIEnv *env, jobject thiz_or_cls /* ... */);\n\n",
            ret_ty, b.jni_symbol
        ));
    }
    c
}
