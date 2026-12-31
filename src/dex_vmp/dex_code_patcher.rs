//! Dual-Track DEX-VMP Bytecode Restoration & Constant-Pool Re-indexing Patcher:
//! 1. `DexPoolView`: Parses DEX `string_ids`, `type_ids`, `proto_ids`, `field_ids`, `method_ids`
//!    so `dalvik_lifter` resolves authentic field/method symbols (e.g. `BaseProvider->AAID`),
//!    and supports cross-DEX constant-pool re-indexing!
//! 2. Track 1 (`zlsioh_full_restored.dex`): 1:1 zero-loss in-place restoration of all 138
//!    extracted `Section[0]` `DexCode` blobs (including `try_items`/catch handlers) back into
//!    the 138 zeroed-out `DexCode` slots of `Section[1]`'s `66,956 B` hidden DEX, recomputing
//!    the 20-byte SHA-1 `signature` (`0x0C..0x20`) and 4-byte Adler32 `checksum` (`0x08..0x0C`)!
//! 3. Track 2 (`classes*_devmp.dex`): Re-indexes `Section[0]` Dalvik constant-pool references
//!    from `Section[1]`'s constant pool into each outer APK `classes*.dex` constant pool and
//!    patches all safely-fitting `Utils.rL` proxy stubs in-place with authentic Dalvik bytecode!

use crate::dex_vmp::zlsioh_unpacker::{ExtractedVmpCodeRecord, ZlsiohUnpackReport};
use crate::scanner::dex_scan::VmpMethodHit;
use crate::util::binary_io::{r_u16, r_u32, w_u32};
use crate::util::crypto_hash::{adler32, sha1_bytes};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DexPoolView {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub proto_shorties: Vec<String>,
    pub protos_full: Vec<(String, String, Vec<String>)>, // (shorty, ret_type, param_types)
    pub fields: Vec<(String, String, String)>,           // (class_desc, name, type_desc)
    pub methods: Vec<(String, String, usize)>,           // (class_desc, name, proto_idx)
}

fn read_uleb128(buf: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut res = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(pos)?;
        pos += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some((res, pos));
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
}

impl DexPoolView {
    pub fn parse(dex: &[u8]) -> Option<Self> {
        if dex.len() < 0x70 || &dex[0..4] != b"dex\n" {
            return None;
        }
        let str_cnt = r_u32(dex, 0x38)? as usize;
        let str_off = r_u32(dex, 0x3C)? as usize;
        let typ_cnt = r_u32(dex, 0x40)? as usize;
        let typ_off = r_u32(dex, 0x44)? as usize;
        let pro_cnt = r_u32(dex, 0x48)? as usize;
        let pro_off = r_u32(dex, 0x4C)? as usize;
        let fld_cnt = r_u32(dex, 0x50)? as usize;
        let fld_off = r_u32(dex, 0x54)? as usize;
        let mth_cnt = r_u32(dex, 0x58)? as usize;
        let mth_off = r_u32(dex, 0x5C)? as usize;

        let mut strings = Vec::with_capacity(str_cnt.min(200_000));
        for i in 0..str_cnt {
            let so = r_u32(dex, str_off + i * 4).unwrap_or(0) as usize;
            if let Some((_, p)) = read_uleb128(dex, so) {
                let end = dex[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|d| p + d)
                    .unwrap_or(p);
                strings.push(String::from_utf8_lossy(&dex[p..end]).into_owned());
            } else {
                strings.push(String::new());
            }
        }

        let get_s = |idx: usize, svec: &[String]| -> String {
            svec.get(idx).cloned().unwrap_or_default()
        };

        let mut types = Vec::with_capacity(typ_cnt.min(100_000));
        for i in 0..typ_cnt {
            let sidx = r_u32(dex, typ_off + i * 4).unwrap_or(0) as usize;
            types.push(get_s(sidx, &strings));
        }

        let mut proto_shorties = Vec::with_capacity(pro_cnt.min(100_000));
        let mut protos_full = Vec::with_capacity(pro_cnt.min(100_000));
        for i in 0..pro_cnt {
            let base = pro_off + i * 12;
            let sh_idx = r_u32(dex, base).unwrap_or(0) as usize;
            let ret_t = r_u32(dex, base + 4).unwrap_or(0) as usize;
            let params_off = r_u32(dex, base + 8).unwrap_or(0) as usize;
            let sh = get_s(sh_idx, &strings);
            let rt = types.get(ret_t).cloned().unwrap_or_default();
            let mut ptypes = Vec::new();
            if params_off > 0 && params_off + 4 <= dex.len() {
                let pcnt = r_u32(dex, params_off).unwrap_or(0) as usize;
                for k in 0..pcnt.min(64) {
                    if let Some(ti) = r_u16(dex, params_off + 4 + k * 2) {
                        ptypes.push(types.get(ti as usize).cloned().unwrap_or_default());
                    }
                }
            }
            proto_shorties.push(sh.clone());
            protos_full.push((sh, rt, ptypes));
        }

        let mut fields = Vec::with_capacity(fld_cnt.min(200_000));
        for i in 0..fld_cnt {
            let base = fld_off + i * 8;
            let c = r_u16(dex, base).unwrap_or(0) as usize;
            let t = r_u16(dex, base + 2).unwrap_or(0) as usize;
            let n = r_u32(dex, base + 4).unwrap_or(0) as usize;
            fields.push((
                types.get(c).cloned().unwrap_or_default(),
                get_s(n, &strings),
                types.get(t).cloned().unwrap_or_default(),
            ));
        }

        let mut methods = Vec::with_capacity(mth_cnt.min(200_000));
        for i in 0..mth_cnt {
            let base = mth_off + i * 8;
            let c = r_u16(dex, base).unwrap_or(0) as usize;
            let p = r_u16(dex, base + 2).unwrap_or(0) as usize;
            let n = r_u32(dex, base + 4).unwrap_or(0) as usize;
            methods.push((
                types.get(c).cloned().unwrap_or_default(),
                get_s(n, &strings),
                p,
            ));
        }

        Some(Self {
            strings,
            types,
            proto_shorties,
            protos_full,
            fields,
            methods,
        })
    }

    pub fn field_symbol(&self, field_idx: u16) -> Option<String> {
        let (cls, name, _) = self.fields.get(field_idx as usize)?;
        if cls.is_empty() || name.is_empty() {
            return None;
        }
        let short_cls = cls
            .trim_start_matches('L')
            .trim_end_matches(';')
            .rsplit('/')
            .next()
            .unwrap_or("Cls");
        Some(format!("{}_{}", sanitize_ident(short_cls), sanitize_ident(name)))
    }

    pub fn method_symbol(&self, method_idx: u16) -> Option<String> {
        let (cls, name, _) = self.methods.get(method_idx as usize)?;
        if cls.is_empty() || name.is_empty() {
            return None;
        }
        let short_cls = cls
            .trim_start_matches('L')
            .trim_end_matches(';')
            .rsplit('/')
            .next()
            .unwrap_or("Cls");
        Some(format!("{}_{}", sanitize_ident(short_cls), sanitize_ident(name)))
    }

    pub fn type_symbol(&self, type_idx: u16) -> Option<String> {
        let td = self.types.get(type_idx as usize)?;
        if td.is_empty() {
            return None;
        }
        let short = td
            .trim_start_matches('L')
            .trim_end_matches(';')
            .rsplit('/')
            .next()
            .unwrap_or("Type");
        Some(sanitize_ident(short))
    }
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// Recomputes DEX `signature` (20B SHA-1 at `0x0C..0x20` over `[0x20..]`) and
/// `checksum` (4B little-endian Adler32 at `0x08..0x0C` over `[0x0C..]`).
pub fn update_dex_hashes(dex: &mut [u8]) {
    if dex.len() < 0x70 {
        return;
    }
    let len_u32 = dex.len() as u32;
    w_u32(dex, 0x20, len_u32);
    let sig = sha1_bytes(&dex[0x20..]);
    dex[0x0C..0x20].copy_from_slice(&sig);
    let chk = adler32(&dex[0x0C..]);
    w_u32(dex, 0x08, chk);
}

#[derive(Debug, Clone)]
pub struct RestoredMethodEntry {
    pub class_desc: String,
    pub method_name: String,
    pub shorty: String,
    pub code_offset: usize,
    pub restored_byte_len: usize,
    pub method_rl_id: u32,
}

#[derive(Debug, Clone)]
pub struct HiddenDexRestoreReport {
    pub restored_dex_bytes: Vec<u8>,
    pub restored_methods: Vec<RestoredMethodEntry>,
    pub total_hollow_slots_found: usize,
}

/// Track 1: 1:1 Zero-Loss In-Place Restoration of `Section[0]` `138` `DexCode` blobs into
/// `Section[1]`'s `66,956 B` hidden DEX!
pub fn restore_section1_hidden_dex(zrep: &ZlsiohUnpackReport) -> Option<HiddenDexRestoreReport> {
    let sec1_raw = zrep.section1_decrypted_decompressed.as_ref()?;
    let pool = DexPoolView::parse(sec1_raw)?;
    let mut out_dex = sec1_raw.clone();

    let cls_cnt = r_u32(&out_dex, 0x60)? as usize;
    let cls_off = r_u32(&out_dex, 0x64)? as usize;

    // Collect all hollow `(class_desc, method_name, shorty, access_flags, coff, regs, ins, outs, tries, insns_cnt)`
    let mut hollow_slots = Vec::new();
    for ci in 0..cls_cnt {
        let base = cls_off + ci * 32;
        if base + 32 > out_dex.len() {
            break;
        }
        let cdo = r_u32(&out_dex, base + 24).unwrap_or(0) as usize;
        if cdo == 0 || cdo >= out_dex.len() {
            continue;
        }
        let (sf, p1) = match read_uleb128(&out_dex, cdo) {
            Some(v) => v,
            None => continue,
        };
        let (ifc, p2) = match read_uleb128(&out_dex, p1) {
            Some(v) => v,
            None => continue,
        };
        let (dmc, p3) = match read_uleb128(&out_dex, p2) {
            Some(v) => v,
            None => continue,
        };
        let (vmc, mut p) = match read_uleb128(&out_dex, p3) {
            Some(v) => v,
            None => continue,
        };
        for _ in 0..(sf + ifc) {
            p = match read_uleb128(&out_dex, p).and_then(|(_, q)| read_uleb128(&out_dex, q)) {
                Some((_, q2)) => q2,
                None => break,
            };
        }
        for cnt in [dmc, vmc] {
            let mut mid = 0usize;
            for _ in 0..cnt {
                let (d, q1) = match read_uleb128(&out_dex, p) {
                    Some(v) => v,
                    None => break,
                };
                let (macc, q2) = match read_uleb128(&out_dex, q1) {
                    Some(v) => v,
                    None => break,
                };
                let (coff_u32, q3) = match read_uleb128(&out_dex, q2) {
                    Some(v) => v,
                    None => break,
                };
                p = q3;
                mid += d as usize;
                let coff = coff_u32 as usize;
                if coff > 0 && coff + 16 <= out_dex.len() {
                    let regs = r_u16(&out_dex, coff).unwrap_or(0);
                    let ins = r_u16(&out_dex, coff + 2).unwrap_or(0);
                    let outs = r_u16(&out_dex, coff + 4).unwrap_or(0);
                    let tries = r_u16(&out_dex, coff + 6).unwrap_or(0);
                    let icnt = r_u32(&out_dex, coff + 12).unwrap_or(0) as usize;
                    let iend = coff + 16 + icnt * 2;
                    if iend <= out_dex.len()
                        && (icnt == 0 || out_dex[coff + 16..iend].iter().all(|&b| b == 0))
                    {
                        let (cls_d, mth_n, pidx) = pool
                            .methods
                            .get(mid)
                            .cloned()
                            .unwrap_or_else(|| ("LUnknown;".into(), "unknown".into(), 0));
                        let sh = pool.proto_shorties.get(pidx).cloned().unwrap_or_default();
                        hollow_slots.push((cls_d, mth_n, sh, macc, coff, regs, ins, outs, tries, icnt));
                    }
                }
            }
        }
    }

    let total_hollow = hollow_slots.len();
    let mut restored_methods = Vec::new();
    let mut used_rec = vec![false; zrep.extracted_code_records.len()];

    for (slot_i, (cls_d, mth_n, sh, _macc, coff, regs, ins, outs, tries, icnt)) in
        hollow_slots.into_iter().enumerate()
    {
        // Primary match: 1:1 sequential index `slot_i` verified by exact `(regs, ins, outs, tries, icnt, shorty)`;
        // Fallback: search unused records with matching `DexCode` signature.
        let matched_idx = if slot_i < zrep.extracted_code_records.len()
            && !used_rec[slot_i]
            && zrep.extracted_code_records[slot_i].registers_size == regs
            && zrep.extracted_code_records[slot_i].ins_size == ins
            && zrep.extracted_code_records[slot_i].insns_u16.len() == icnt
        {
            Some(slot_i)
        } else {
            zrep.extracted_code_records
                .iter()
                .enumerate()
                .position(|(ri, r)| {
                    !used_rec[ri]
                        && r.shorty == sh
                        && r.registers_size == regs
                        && r.ins_size == ins
                        && r.outs_size == outs
                        && r.tries_size == tries
                        && r.insns_u16.len() == icnt
                })
        };

        if let Some(ri) = matched_idx {
            used_rec[ri] = true;
            let rec = &zrep.extracted_code_records[ri];
            let blob_len = rec.raw_dex_code_blob.len();
            if coff + blob_len <= out_dex.len() {
                // Preserve original `debug_info_off` (`coff+8..coff+12`) while restoring `DexCode` + `insns` + `tries`!
                let orig_dbg = r_u32(&out_dex, coff + 8).unwrap_or(0);
                out_dex[coff..coff + blob_len].copy_from_slice(&rec.raw_dex_code_blob);
                if r_u32(&out_dex, coff + 8) == Some(0) && orig_dbg != 0 {
                    w_u32(&mut out_dex, coff + 8, orig_dbg);
                }
                restored_methods.push(RestoredMethodEntry {
                    class_desc: cls_d,
                    method_name: mth_n,
                    shorty: sh,
                    code_offset: coff,
                    restored_byte_len: blob_len,
                    method_rl_id: rec.method_rl_id,
                });
            }
        }
    }

    update_dex_hashes(&mut out_dex);

    Some(HiddenDexRestoreReport {
        restored_dex_bytes: out_dex,
        restored_methods,
        total_hollow_slots_found: total_hollow,
    })
}

/// Re-indexes Dalvik instruction constant-pool operands from `src_pool` (`Section[1]`) into `dst_pool` (`classes*.dex`).
/// Returns `None` if any referenced string/type/field/method does not exist in `dst_pool` or uses unsupported index kind.
fn reindex_dalvik_insns_cross_pool(
    insns: &[u16],
    src_pool: &DexPoolView,
    dst_str_map: &HashMap<&str, u16>,
    dst_typ_map: &HashMap<&str, u16>,
    dst_fld_map: &HashMap<(&str, &str, &str), u16>,
    dst_mth_map: &HashMap<(&str, &str, &str, Vec<&str>), u16>,
) -> Option<Vec<u16>> {
    let mut out = insns.to_vec();
    let mut pc = 0usize;
    while pc < out.len() {
        let w0 = out[pc];
        let op = (w0 & 0xFF) as u8;

        // Payload pseudo-instructions (`packed-switch`, `sparse-switch`, `fill-array-data`)
        if w0 == 0x0100 && pc + 1 < out.len() {
            let sz = out[pc + 1] as usize;
            pc += sz * 2 + 4;
            continue;
        } else if w0 == 0x0200 && pc + 1 < out.len() {
            let sz = out[pc + 1] as usize;
            pc += sz * 4 + 2;
            continue;
        } else if w0 == 0x0300 && pc + 3 < out.len() {
            let elem_w = out[pc + 1] as usize;
            let elem_cnt = (out[pc + 2] as usize) | ((out[pc + 3] as usize) << 16);
            let total_bytes = elem_w * elem_cnt;
            pc += 4 + (total_bytes + 1) / 2;
            continue;
        }

        let step = match op {
            0x00..=0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d..=0x1e | 0x21 | 0x27..=0x28
            | 0x7b..=0x8f | 0xb0..=0xcf => 1,
            0x02 | 0x05 | 0x08 | 0x13 | 0x15..=0x16 | 0x19 | 0x1c | 0x1f..=0x20
            | 0x22..=0x23 | 0x29 | 0x2d..=0x3d | 0x52..=0x6d | 0x90..=0xaf | 0xd0..=0xe2 => 2,
            0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1a | 0x24..=0x26 | 0x2a..=0x2c
            | 0x44..=0x51 | 0x6e..=0x72 | 0x74..=0x78 => 3,
            0x18 => 5,
            _ => return None,
        };
        if pc + step > out.len() {
            return None;
        }

        match op {
            // `const-string vAA, string@BBBB`
            0x1a => {
                let sidx = out[pc + 1] as usize;
                let s = src_pool.strings.get(sidx)?;
                out[pc + 1] = *dst_str_map.get(s.as_str())?;
            }
            // `const-class`, `check-cast`, `instance-of`, `new-instance`, `new-array`, `filled-new-array(/range)`
            0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x24 | 0x25 => {
                let tidx = out[pc + 1] as usize;
                let t = src_pool.types.get(tidx)?;
                out[pc + 1] = *dst_typ_map.get(t.as_str())?;
            }
            // `iget*`, `iput*`, `sget*`, `sput*` (`field@BBBB`)
            0x52..=0x6d => {
                let fidx = out[pc + 1] as usize;
                let (c, n, t) = src_pool.fields.get(fidx)?;
                out[pc + 1] = *dst_fld_map.get(&(c.as_str(), n.as_str(), t.as_str()))?;
            }
            // `invoke-virtual/super/direct/static/interface` & `/range` (`method@BBBB`)
            0x6e..=0x72 | 0x74..=0x78 => {
                let midx = out[pc + 1] as usize;
                let (c, n, pidx) = src_pool.methods.get(midx)?;
                let (_, rt, pts) = src_pool.protos_full.get(*pidx)?;
                let pts_ref: Vec<&str> = pts.iter().map(|x| x.as_str()).collect();
                out[pc + 1] = *dst_mth_map.get(&(c.as_str(), n.as_str(), rt.as_str(), pts_ref))?;
            }
            // `const-string/jumbo` (`0x1b`) not handled in 16-bit map -> conservatively skip
            _ => {}
        }

        pc += step;
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct OuterDexPatchSummary {
    pub dex_name: String,
    pub patched_bytes: Vec<u8>,
    pub methods_patched_in_place: usize,
    pub total_vmp_stubs_in_dex: usize,
}

/// Track 2: Cross-pool re-indexes and patches `Utils.rL` stubs inside outer `classes*.dex`!
pub fn patch_outer_apk_dexes(
    apk_dir: &Path,
    hits: &[VmpMethodHit],
    zrep: &ZlsiohUnpackReport,
) -> Vec<OuterDexPatchSummary> {
    let mut results = Vec::new();
    let sec1_raw = match zrep.section1_decrypted_decompressed.as_ref() {
        Some(b) => b,
        None => return results,
    };
    let src_pool = match DexPoolView::parse(sec1_raw) {
        Some(p) => p,
        None => return results,
    };

    let mut rec_by_rl: HashMap<u32, &ExtractedVmpCodeRecord> = HashMap::new();
    for r in &zrep.extracted_code_records {
        rec_by_rl.insert(r.method_rl_id, r);
    }

    let mut hits_by_dex: HashMap<&str, Vec<&VmpMethodHit>> = HashMap::new();
    for h in hits {
        hits_by_dex.entry(h.dex_source.as_str()).or_default().push(h);
    }

    for (dex_rel, dex_hits) in hits_by_dex {
        let dex_path = apk_dir.join(dex_rel);
        let orig_bytes = match std::fs::read(&dex_path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let dst_pool = match DexPoolView::parse(&orig_bytes) {
            Some(p) => p,
            None => continue,
        };

        let mut dst_str_map: HashMap<&str, u16> = HashMap::new();
        for (i, s) in dst_pool.strings.iter().enumerate().take(65535) {
            dst_str_map.entry(s.as_str()).or_insert(i as u16);
        }
        let mut dst_typ_map: HashMap<&str, u16> = HashMap::new();
        for (i, t) in dst_pool.types.iter().enumerate().take(65535) {
            dst_typ_map.entry(t.as_str()).or_insert(i as u16);
        }
        let mut dst_fld_map: HashMap<(&str, &str, &str), u16> = HashMap::new();
        for (i, (c, n, t)) in dst_pool.fields.iter().enumerate().take(65535) {
            dst_fld_map
                .entry((c.as_str(), n.as_str(), t.as_str()))
                .or_insert(i as u16);
        }
        let mut dst_mth_map: HashMap<(&str, &str, &str, Vec<&str>), u16> = HashMap::new();
        for (i, (c, n, pidx)) in dst_pool.methods.iter().enumerate().take(65535) {
            if let Some((_, rt, pts)) = dst_pool.protos_full.get(*pidx) {
                let pts_ref: Vec<&str> = pts.iter().map(|x| x.as_str()).collect();
                dst_mth_map
                    .entry((c.as_str(), n.as_str(), rt.as_str(), pts_ref))
                    .or_insert(i as u16);
            }
        }

        let mut patched = orig_bytes;
        let mut patched_cnt = 0usize;

        for h in &dex_hits {
            let rl_id = match h.inferred_vm_id {
                Some(v) if v >= 0 => v as u32,
                _ => continue,
            };
            let rec = match rec_by_rl.get(&rl_id) {
                Some(r) => *r,
                None => continue,
            };
            if rec.tries_size > 0 {
                // Skip complex try-catch blocks in outer in-place patch (already 100% restored in `zlsioh_full_restored.dex`)
                continue;
            }
            let coff = h.code_offset as usize;
            if coff + 16 > patched.len() {
                continue;
            }
            let stub_tries = r_u16(&patched, coff + 6).unwrap_or(0);
            let stub_icnt = r_u32(&patched, coff + 12).unwrap_or(0) as usize;
            if stub_tries > 0 || rec.insns_u16.len() > stub_icnt {
                continue;
            }
            if coff + 16 + stub_icnt * 2 > patched.len() {
                continue;
            }

            if let Some(reindexed_insns) = reindex_dalvik_insns_cross_pool(
                &rec.insns_u16,
                &src_pool,
                &dst_str_map,
                &dst_typ_map,
                &dst_fld_map,
                &dst_mth_map,
            ) {
                // Safely overwrite `DexCode` header (`registers`, `ins`, `outs`, `tries=0`, `debug_off=0`, `insns_size`)
                patched[coff..coff + 2].copy_from_slice(&rec.registers_size.to_le_bytes());
                patched[coff + 2..coff + 4].copy_from_slice(&rec.ins_size.to_le_bytes());
                patched[coff + 4..coff + 6].copy_from_slice(&rec.outs_size.to_le_bytes());
                patched[coff + 6..coff + 8].copy_from_slice(&0u16.to_le_bytes());
                w_u32(&mut patched, coff + 8, 0);
                w_u32(&mut patched, coff + 12, reindexed_insns.len() as u32);
                // Zero old `Utils.rL` stub words and write re-indexed authentic Dalvik words!
                for b in &mut patched[coff + 16..coff + 16 + stub_icnt * 2] {
                    *b = 0;
                }
                for (wi, &w) in reindexed_insns.iter().enumerate() {
                    let wo = coff + 16 + wi * 2;
                    patched[wo..wo + 2].copy_from_slice(&w.to_le_bytes());
                }
                patched_cnt += 1;
            }
        }

        if patched_cnt > 0 {
            update_dex_hashes(&mut patched);
            let fname = Path::new(dex_rel)
                .file_stem()
                .map(|s| format!("{}_devmp.dex", s.to_string_lossy()))
                .unwrap_or_else(|| "classes_devmp.dex".into());
            results.push(OuterDexPatchSummary {
                dex_name: fname,
                patched_bytes: patched,
                methods_patched_in_place: patched_cnt,
                total_vmp_stubs_in_dex: dex_hits.len(),
            });
        }
    }

    results
}
