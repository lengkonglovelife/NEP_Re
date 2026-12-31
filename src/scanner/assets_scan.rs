//! NEP / YiDun Asset & Encrypted Payload Scanner.

use crate::util::crypto_hash::{adler32, shannon_entropy};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct AssetHit {
    pub rel_path: String,
    pub size: u64,
    pub entropy: f64,
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct AssetsScanResult {
    pub hits: Vec<AssetHit>,
    pub nep_version_json: Option<String>,
    pub nep_cfg_decoded_json: Option<String>,
    pub protected_so_targets: Vec<String>,
    pub ntcfg_key_hash: Option<String>,
    pub ntcfg_project_code: Option<String>,
    pub decrypted_hidden_dex: Option<(String, Vec<u8>)>,
    pub zlsioh_container_bytes: Option<Vec<u8>>,
}

pub fn try_decrypt_ntcfgss_dex(raw: &[u8]) -> Option<(Vec<u8>, bool)> {
    if raw.len() < 0x1000 {
        return None;
    }
    let mut buf = raw.to_vec();
    for blk in 0..4usize {
        let key = (0x51u8).wrapping_add((blk as u8) * 2);
        let start = blk * 0x400;
        for b in &mut buf[start..start + 0x400] {
            if *b != 0 && *b != key {
                *b ^= key;
            }
        }
    }
    if &buf[0..4] != b"dex\n" {
        return None;
    }
    let hdr_checksum = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let calc_checksum = adler32(&buf[12..]);
    Some((buf, hdr_checksum == calc_checksum))
}

fn parse_ntcfg_meta(data: &[u8]) -> (Option<String>, Option<String>, Vec<(String, u32)>) {
    let mut targets = Vec::new();
    if data.len() < 16 {
        return (None, None, targets);
    }
    let rd_u32 = |off: usize| -> Option<u32> {
        let s = data.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let count = rd_u32(0).unwrap_or(0) as usize;
    let mut pos = 8usize;

    let read_lstr = |p: &mut usize| -> Option<String> {
        let len = rd_u32(*p)? as usize;
        *p += 4;
        let s = data.get(*p..*p + len)?;
        *p += len;
        Some(String::from_utf8_lossy(s).into_owned())
    };

    let proj = read_lstr(&mut pos);
    let khash = read_lstr(&mut pos);
    for _ in 0..count.min(32) {
        if let Some(so_name) = read_lstr(&mut pos) {
            let flags = rd_u32(pos).unwrap_or(0);
            pos = pos.saturating_add(4);
            targets.push((so_name, flags));
        } else {
            break;
        }
    }
    (proj, khash, targets)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                collect_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

pub fn scan_assets(apk_root: &Path) -> AssetsScanResult {
    let mut res = AssetsScanResult::default();
    let assets_dir = apk_root.join("assets");
    if !assets_dir.exists() {
        return res;
    }

    let mut files = Vec::new();
    collect_files(&assets_dir, &mut files);

    for fp in files {
        let rel = fp
            .strip_prefix(apk_root)
            .unwrap_or(&fp)
            .to_string_lossy()
            .replace('\\', "/");
        let fname = fp
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let meta_len = fs::metadata(&fp).map(|m| m.len()).unwrap_or(0);

        match fname.as_str() {
            "__version" => {
                if let Ok(data) = fs::read(&fp) {
                    let txt = String::from_utf8_lossy(&data).trim().to_string();
                    res.nep_version_json = Some(txt.clone());
                    res.hits.push(AssetHit {
                        rel_path: rel,
                        size: meta_len,
                        entropy: shannon_entropy(&data),
                        category: "NEP_SHELL_VERSION".into(),
                        detail: format!("NEP Packer Version Metadata: {}", txt),
                    });
                }
            }
            "__unicfg" => {
                if let Ok(data) = fs::read(&fp) {
                    let txt = String::from_utf8_lossy(&data).trim().to_string();
                    res.hits.push(AssetHit {
                        rel_path: rel,
                        size: meta_len,
                        entropy: shannon_entropy(&data),
                        category: "NEP_SHELL_UNICFG".into(),
                        detail: format!("UniSec Switch Flag: {}", txt),
                    });
                }
            }
            "__cfg.data" => {
                if let Ok(data) = fs::read(&fp) {
                    let xored: Vec<u8> = data.iter().map(|b| b ^ 0x59).collect();
                    let txt = String::from_utf8_lossy(&xored).trim().to_string();
                    res.nep_cfg_decoded_json = Some(txt.clone());
                    res.hits.push(AssetHit {
                        rel_path: rel,
                        size: meta_len,
                        entropy: shannon_entropy(&data),
                        category: "NEP_SHELL_CONFIG_XOR59".into(),
                        detail: format!("Decoded (XOR 0x59): {}", txt),
                    });
                }
            }
            "_ntcfg_.data" => {
                if let Ok(data) = fs::read(&fp) {
                    let (proj, khash, targets) = parse_ntcfg_meta(&data);
                    res.ntcfg_project_code = proj.clone();
                    res.ntcfg_key_hash = khash.clone();
                    for (t, _) in &targets {
                        res.protected_so_targets.push(t.clone());
                    }
                    let t_desc: Vec<String> = targets
                        .iter()
                        .map(|(n, f)| format!("{}(flags=0x{:x})", n, f))
                        .collect();
                    res.hits.push(AssetHit {
                        rel_path: rel,
                        size: meta_len,
                        entropy: shannon_entropy(&data),
                        category: "NEP_SO_PROTECT_MANIFEST".into(),
                        detail: format!(
                            "project={:?}, key_hash={:?}, protected_sos=[{}]",
                            proj.unwrap_or_default(),
                            khash.unwrap_or_default(),
                            t_desc.join(", ")
                        ),
                    });
                }
            }
            "_ntcfgss.dat" => {
                if let Ok(data) = fs::read(&fp) {
                    let ent = shannon_entropy(&data[..data.len().min(65536)]);
                    if let Some((dec_dex, csum_ok)) = try_decrypt_ntcfgss_dex(&data) {
                        let dex_ver = String::from_utf8_lossy(&dec_dex[4..7]).to_string();
                        let cls_cnt = u32::from_le_bytes([
                            dec_dex[96], dec_dex[97], dec_dex[98], dec_dex[99],
                        ]);
                        let mth_cnt = u32::from_le_bytes([
                            dec_dex[88], dec_dex[89], dec_dex[90], dec_dex[91],
                        ]);
                        res.hits.push(AssetHit {
                            rel_path: rel.clone(),
                            size: meta_len,
                            entropy: ent,
                            category: "NEP_ENCRYPTED_DEX_PAYLOAD".into(),
                            detail: format!(
                                "Encrypted Primary DEX (4KB chunked XOR [0x51,0x53,0x55,0x57]): DEX v{}, classes={}, methods={}, adler32_verified={}",
                                dex_ver, cls_cnt, mth_cnt, csum_ok
                            ),
                        });
                        res.decrypted_hidden_dex = Some((rel, dec_dex));
                    }
                }
            }
            "zlsioh.dat" => {
                if let Ok(data) = fs::read(&fp) {
                    let ent = shannon_entropy(&data);
                    let ver = if data.len() >= 4 {
                        u32::from_le_bytes([data[0], data[1], data[2], data[3]])
                    } else {
                        0
                    };
                    let sec_cnt = if data.len() >= 36 {
                        u32::from_le_bytes([data[32], data[33], data[34], data[35]])
                    } else {
                        0
                    };
                    res.hits.push(AssetHit {
                        rel_path: rel,
                        size: meta_len,
                        entropy: ent,
                        category: "YIDUN_SECSDK_DEX_VMP_CONTAINER".into(),
                        detail: format!(
                            "YiDun secsdk DEX-VMP 3-section container (ver=0x{:x}, sections={}, extracted Dalvik code_items + class remap table)",
                            ver, sec_cnt
                        ),
                    });
                    res.zlsioh_container_bytes = Some(data);
                }
            }
            _ => {
                if fname.ends_with(".so") || fname.starts_with("libunisec") {
                    if let Ok(data) = fs::read(&fp) {
                        if data.starts_with(b"\x7fELF")
                            && (fname.contains("unisec") || fname.contains("nep"))
                        {
                            res.hits.push(AssetHit {
                                rel_path: rel,
                                size: meta_len,
                                entropy: shannon_entropy(&data[..data.len().min(65536)]),
                                category: "NEP_ASSET_SHELL_ELF".into(),
                                detail: format!(
                                    "Cross-ABI NEP/UniSec Shell Native Loader in assets ({})",
                                    fname
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    res
}
