//! Android Binary XML (AXML) parser for extracting Manifest package,
//! proxy Application chains (UFProxyApplication -> StubApp -> RealApp), and meta-data.

use crate::util::binary_io::{r_i32, r_u16, r_u32};

#[derive(Debug, Clone, Default)]
pub struct ManifestReport {
    pub package_name: String,
    pub version_name: String,
    pub version_code: String,
    pub application_name: String,
    pub app_component_factory: String,
    pub unifix_application_class: String,
    pub real_application_class: String,
    pub native_lib_name: String,
    pub shell_hits: Vec<String>,
    pub interesting_metadata: Vec<(String, String)>,
}

pub fn parse_manifest(data: &[u8]) -> ManifestReport {
    let mut rep = ManifestReport::default();
    if data.len() < 8 || r_u32(data, 0) != Some(0x0008_0003) {
        return rep;
    }

    let mut pos = 8usize;
    let mut strings: Vec<String> = Vec::new();

    while pos + 8 <= data.len() {
        let ctype = match r_u16(data, pos) {
            Some(v) => v,
            None => break,
        };
        let csize = match r_u32(data, pos + 4) {
            Some(v) if v >= 8 => v as usize,
            _ => break,
        };
        if pos + csize > data.len() {
            break;
        }

        if ctype == 0x0001 && csize >= 28 {
            let scount = r_u32(data, pos + 8).unwrap_or(0) as usize;
            let flags = r_u32(data, pos + 16).unwrap_or(0);
            let str_start = r_u32(data, pos + 20).unwrap_or(0) as usize;
            let is_utf8 = (flags & (1 << 8)) != 0;
            let pool_base = pos + str_start;

            for i in 0..scount {
                let off = match r_u32(data, pos + 28 + i * 4) {
                    Some(v) => v as usize,
                    None => {
                        strings.push(String::new());
                        continue;
                    }
                };
                let mut p = pool_base + off;
                if p >= pos + csize || p >= data.len() {
                    strings.push(String::new());
                    continue;
                }
                if is_utf8 {
                    let u16len = data[p];
                    p += if (u16len & 0x80) != 0 { 2 } else { 1 };
                    if p >= data.len() {
                        strings.push(String::new());
                        continue;
                    }
                    let b0 = data[p];
                    let u8len = if (b0 & 0x80) != 0 {
                        let b1 = *data.get(p + 1).unwrap_or(&0);
                        p += 2;
                        (((b0 & 0x7F) as usize) << 8) | (b1 as usize)
                    } else {
                        p += 1;
                        b0 as usize
                    };
                    let slice = data.get(p..p.saturating_add(u8len)).unwrap_or(&[]);
                    strings.push(String::from_utf8_lossy(slice).into_owned());
                } else {
                    let u16len0 = r_u16(data, p).unwrap_or(0);
                    let u16len = if (u16len0 & 0x8000) != 0 {
                        let u16len1 = r_u16(data, p + 2).unwrap_or(0);
                        p += 4;
                        (((u16len0 & 0x7FFF) as usize) << 16) | (u16len1 as usize)
                    } else {
                        p += 2;
                        u16len0 as usize
                    };
                    let byte_len = u16len.saturating_mul(2);
                    if let Some(slice) = data.get(p..p.saturating_add(byte_len)) {
                        let u16s: Vec<u16> = slice
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        strings.push(String::from_utf16_lossy(&u16s));
                    } else {
                        strings.push(String::new());
                    }
                }
            }
        } else if ctype == 0x0102 && csize >= 36 {
            let name_idx = r_i32(data, pos + 20).unwrap_or(-1);
            let attr_start = r_u16(data, pos + 24).unwrap_or(0) as usize;
            let attr_size = r_u16(data, pos + 26).unwrap_or(20) as usize;
            let attr_count = r_u16(data, pos + 28).unwrap_or(0) as usize;

            let ename = if name_idx >= 0 && (name_idx as usize) < strings.len() {
                strings[name_idx as usize].as_str()
            } else {
                ""
            };

            if matches!(ename, "manifest" | "application" | "meta-data") && attr_size >= 20 {
                let mut attrs: Vec<(String, String)> = Vec::with_capacity(attr_count);
                let abase = pos + 16 + attr_start;
                for i in 0..attr_count {
                    let ap = abase + i * attr_size;
                    if ap + 20 > pos + csize {
                        break;
                    }
                    let aname = r_i32(data, ap + 4).unwrap_or(-1);
                    let raw_val = r_i32(data, ap + 8).unwrap_or(-1);
                    let dtype = *data.get(ap + 15).unwrap_or(&0);
                    let dval = r_u32(data, ap + 16).unwrap_or(0);

                    let k = if aname >= 0 && (aname as usize) < strings.len() {
                        strings[aname as usize].clone()
                    } else {
                        format!("attr_{}", aname)
                    };
                    let v = if raw_val >= 0 && (raw_val as usize) < strings.len() {
                        strings[raw_val as usize].clone()
                    } else if dtype == 3 && (dval as usize) < strings.len() {
                        strings[dval as usize].clone()
                    } else {
                        format!("0x{:x}", dval)
                    };
                    attrs.push((k, v));
                }

                let get_attr = |key: &str| -> Option<String> {
                    attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
                };

                match ename {
                    "manifest" => {
                        if let Some(v) = get_attr("package") {
                            rep.package_name = v;
                        }
                        if let Some(v) = get_attr("versionName") {
                            rep.version_name = v;
                        }
                        if let Some(v) = get_attr("versionCode") {
                            rep.version_code = v;
                        }
                    }
                    "application" => {
                        if let Some(v) = get_attr("name") {
                            rep.application_name = v;
                        }
                        if let Some(v) = get_attr("appComponentFactory") {
                            rep.app_component_factory = v;
                        }
                    }
                    "meta-data" => {
                        let mname = get_attr("name").unwrap_or_default();
                        let mval = get_attr("value")
                            .or_else(|| get_attr("resource"))
                            .unwrap_or_default();
                        if mname == "UNIFIX_APPLICATION_CLASS_NAME" {
                            rep.unifix_application_class = mval.clone();
                        } else if mname == "APPLICATION_CLASS_NAME" {
                            rep.real_application_class = mval.clone();
                        } else if mname == "android.app.lib_name" {
                            rep.native_lib_name = mval.clone();
                        }
                        let lower = mname.to_ascii_lowercase();
                        if ["protect", "nep", "nis", "sec", "unifix", "application_class_name", "lib_name"]
                            .iter()
                            .any(|kw| lower.contains(kw))
                            || mval.contains("protect")
                            || mval.contains("StubApp")
                        {
                            rep.interesting_metadata.push((mname, mval));
                        }
                    }
                    _ => {}
                }
            }
        }
        pos += csize;
    }

    if rep.application_name.contains("protect.StubApp")
        || rep.unifix_application_class.contains("protect.StubApp")
    {
        rep.shell_hits.push(format!(
            "NEP_DEX_SHELL_PROXY_APP(entry={}, stub={}, real={})",
            rep.application_name, rep.unifix_application_class, rep.real_application_class
        ));
    }
    rep
}
