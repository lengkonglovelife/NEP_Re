//! YiDun `secsdk` `assets/zlsioh.dat` (`magic = 0x30601`) 3-Section DEX-VMP Container Unpacker.
//! Unpacks:
//! - Embedded header `+0x08..+0x1f` (`23 B`): RC4-decrypted via `libsecsdk.so` derived master key
//!   (`"93dahdkha123asdh"`) to obtain dynamic section key `d:708533991E212B89`!
//! - `Section[0]` (`type=7`, `flag=0`, `zlib`): `138` extracted Dalvik `DexCode` records (`12,160 B`).
//! - `Section[1]` (`type=5`, `flag=1`, 4096B-prefix RC4 + `zlib`): `66,956 B` hidden `dex\n035\x00`
//!   containing 98 isolated classes and 138 zeroed-out `DexCode` slots!
//! - `Section[2]` (`type=9`, `flag=0`, `zlib`): `194,298 B` Support/AndroidX class descriptor remap table.

use crate::dex_vmp::zlsioh_rc4_extractor::{derive_zlsioh_keys, rc4_transform_prefix};
use crate::util::binary_io::{r_u16, r_u32};
use crate::util::zlib_inflate::decompress_zlib;

#[derive(Debug, Clone)]
pub struct ExtractedVmpCodeRecord {
    pub record_index: usize,
    pub method_rl_id: u32,
    pub shorty: String,
    pub access_flags: u32,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub insns_u16: Vec<u16>,
    /// Complete raw `DexCode` blob (`16B header + insns + optional padding/try_items/handlers`)
    /// for 1:1 zero-loss in-place restoration into `Section[1]` hidden DEX!
    pub raw_dex_code_blob: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ZlsiohUnpackReport {
    pub container_version: u32,
    pub decrypted_header_config: String,
    pub dynamic_rc4_key_ascii: String,
    pub section_count: u32,
    pub extracted_code_records: Vec<ExtractedVmpCodeRecord>,
    pub raw_section0_decompressed: Vec<u8>,
    pub section1_decrypted_decompressed: Option<Vec<u8>>,
    pub class_remap_entries_count: usize,
    pub class_remap_sample: Vec<String>,
}

fn parse_section0_code_records(sec0: &[u8]) -> Vec<ExtractedVmpCodeRecord> {
    let mut records = Vec::new();
    let count = r_u32(sec0, 0).unwrap_or(0) as usize;
    let mut pos = 4usize;

    for idx in 0..count.min(4096) {
        if pos + 8 > sec0.len() {
            break;
        }
        let shorty_len = r_u32(sec0, pos).unwrap_or(0) as usize;
        if shorty_len == 0 || shorty_len > 256 {
            break;
        }
        let spad = (shorty_len + 3) & !3;
        let meta_off = pos + 4 + spad;
        if meta_off + 12 + 16 > sec0.len() {
            break;
        }
        let shorty = String::from_utf8_lossy(&sec0[pos + 4..pos + 4 + shorty_len]).into_owned();
        let access_flags = r_u32(sec0, meta_off).unwrap_or(0);
        let method_rl_id = r_u32(sec0, meta_off + 4).unwrap_or(idx as u32);
        let code_blob_sz = r_u32(sec0, meta_off + 8).unwrap_or(0) as usize;

        let dex_code_off = meta_off + 12;
        if dex_code_off + code_blob_sz > sec0.len() || code_blob_sz < 16 {
            break;
        }

        let registers_size = r_u16(sec0, dex_code_off).unwrap_or(0);
        let ins_size = r_u16(sec0, dex_code_off + 2).unwrap_or(0);
        let outs_size = r_u16(sec0, dex_code_off + 4).unwrap_or(0);
        let tries_size = r_u16(sec0, dex_code_off + 6).unwrap_or(0);
        let insns_cnt = r_u32(sec0, dex_code_off + 12).unwrap_or(0) as usize;

        let insns_byte_start = dex_code_off + 16;
        let insns_byte_end = insns_byte_start.saturating_add(insns_cnt * 2);
        if insns_byte_end > dex_code_off + code_blob_sz {
            break;
        }

        let mut insns_u16 = Vec::with_capacity(insns_cnt);
        for k in 0..insns_cnt {
            if let Some(w) = r_u16(sec0, insns_byte_start + k * 2) {
                insns_u16.push(w);
            }
        }
        let raw_dex_code_blob = sec0[dex_code_off..dex_code_off + code_blob_sz].to_vec();

        records.push(ExtractedVmpCodeRecord {
            record_index: idx,
            method_rl_id,
            shorty,
            access_flags,
            registers_size,
            ins_size,
            outs_size,
            tries_size,
            insns_u16,
            raw_dex_code_blob,
        });

        pos = (dex_code_off + code_blob_sz + 3) & !3;
    }

    records
}

pub fn unpack_zlsioh_container(
    raw: &[u8],
    libsecsdk_raw: Option<&[u8]>,
    extra_candidate_keys: &[Vec<u8>],
) -> Option<ZlsiohUnpackReport> {
    if raw.len() < 0x60 {
        return None;
    }
    let ver = r_u32(raw, 0)?;
    if ver != 0x0003_0601 {
        return None;
    }
    let key_info = derive_zlsioh_keys(raw, libsecsdk_raw)?;
    let sec_cnt = r_u32(raw, 0x20)?.min(8);

    let mut raw_section0 = Vec::new();
    let mut extracted_records = Vec::new();
    let mut sec1_dec = None;
    let mut used_dyn_key = String::new();
    let mut remap_cnt = 0usize;
    let mut remap_sample = Vec::new();

    for i in 0..(sec_cnt as usize) {
        let base = 0x24 + i * 20;
        if base + 20 > raw.len() {
            break;
        }
        let stype = r_u32(raw, base)?;
        let soff = r_u32(raw, base + 4)? as usize;
        let suncomp = r_u32(raw, base + 8)? as usize;
        let scomp = r_u32(raw, base + 12)? as usize;
        let sflag = r_u32(raw, base + 16)?;

        if soff + scomp > raw.len() {
            continue;
        }
        let chunk = &raw[soff..soff + scomp];

        if sflag == 0 {
            if let Some(dec) = decompress_zlib(chunk, suncomp) {
                if stype == 7 {
                    extracted_records = parse_section0_code_records(&dec);
                    raw_section0 = dec;
                } else if stype == 9 {
                    let txt = String::from_utf8_lossy(&dec);
                    for line in txt.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            remap_cnt += 1;
                            if remap_sample.len() < 12 {
                                remap_sample.push(trimmed.to_string());
                            }
                        }
                    }
                }
            }
        } else if stype == 5 {
            let mut all_keys: Vec<Vec<u8>> = Vec::new();
            if let Some(ref dk) = key_info.dynamic_section_key {
                all_keys.push(dk.clone());
            }
            all_keys.push(key_info.master_key.clone());
            all_keys.extend(extra_candidate_keys.iter().cloned());

            for k in &all_keys {
                let candidate = rc4_transform_prefix(k, chunk, 0x1000);
                if candidate.starts_with(&[0x78]) {
                    if let Some(dec) = decompress_zlib(&candidate, suncomp) {
                        used_dyn_key = String::from_utf8_lossy(k).into_owned();
                        sec1_dec = Some(dec);
                        break;
                    }
                }
            }
        }
    }

    Some(ZlsiohUnpackReport {
        container_version: ver,
        decrypted_header_config: key_info.decrypted_header_text,
        dynamic_rc4_key_ascii: used_dyn_key,
        section_count: sec_cnt,
        extracted_code_records: extracted_records,
        raw_section0_decompressed: raw_section0,
        section1_decrypted_decompressed: sec1_dec,
        class_remap_entries_count: remap_cnt,
        class_remap_sample: remap_sample,
    })
}
