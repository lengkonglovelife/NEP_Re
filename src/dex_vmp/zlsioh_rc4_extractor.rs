//! YiDun `libsecsdk.so` -> `assets/zlsioh.dat` Two-Tier RC4 Key Derivation & Header Decryptor.
//!
//! Empirical Key Chain (`ZlsiohContainer` vtable `0x60c20..0x60c58`):
//! 1. Static master RC4 key derivation (`sub_132cc @ 0x132cc`):
//!    Reads 16-byte seed in `libsecsdk.so` `.data` (`0x6264d`) and XORs with 8-`u32` table
//!    `[1, 2, 3, 4, 5, 6, 7, 8]` (`0x46dd4`) modulo 8, masked with `& 0x7f` -> `"93dahdkha123asdh"`.
//! 2. Embedded container dynamic header (`zlsioh.dat + 0x04`):
//!    `u32 enc_hdr_len` (`0x17` = 23 bytes) at `+0x04`, payload at `+0x08..+0x08+enc_hdr_len`.
//!    Standard RC4 with master key `"93dahdkha123asdh"` decrypts `"d:708533991E212B89\no:1\n"`.
//! 3. `d:<section_key>` (`"708533991E212B89"`) decrypts the first `min(comp_size, 0x1000)` bytes
//!    of `Section[1]` (`type=5, flag=1`), yielding the zlib stream of the `66,956 B` hidden DEX!

use crate::util::binary_io::r_u32;

#[derive(Debug, Clone)]
pub struct ZlsiohDerivedKeys {
    pub master_key: Vec<u8>,
    pub decrypted_header_text: String,
    pub dynamic_section_key: Option<Vec<u8>>,
}

pub fn rc4_transform_prefix(key: &[u8], data: &[u8], max_prefix: usize) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + (s[i] as usize) + (key[i % key.len()] as usize)) & 0xFF;
        s.swap(i, j);
    }
    let mut out = data.to_vec();
    let limit = out.len().min(max_prefix);
    let mut ii = 0usize;
    let mut jj = 0usize;
    for b in &mut out[..limit] {
        ii = (ii + 1) & 0xFF;
        jj = (jj + (s[ii] as usize)) & 0xFF;
        s.swap(ii, jj);
        let k = s[((s[ii] as usize) + (s[jj] as usize)) & 0xFF];
        *b ^= k;
    }
    out
}

/// Automatically scans `libsecsdk.so` for the 16-byte high-bit seed (`0xb8, 0xb1, ...`),
/// verifying each derived 16-byte candidate against `zlsioh.dat`'s embedded RC4 header (`"d:..."`)
/// so false-positive machine-code slices in multi-ABI binaries can never poison key extraction!
pub fn extract_master_key_from_libsecsdk(
    zlsioh_hdr_cipher: &[u8],
    libsecsdk_raw: Option<&[u8]>,
) -> Vec<u8> {
    if let Some(so) = libsecsdk_raw {
        for win_start in 0..so.len().saturating_sub(17) {
            if so[win_start + 16] != 0 {
                continue;
            }
            let slice = &so[win_start..win_start + 16];
            if slice.iter().all(|&b| b >= 0x80) {
                let derived: Vec<u8> = slice
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| (b ^ (((i % 8) + 1) as u8)) & 0x7F)
                    .collect();
                if derived
                    .iter()
                    .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit())
                {
                    if zlsioh_hdr_cipher.is_empty() {
                        return derived;
                    }
                    let probe = rc4_transform_prefix(&derived, zlsioh_hdr_cipher, zlsioh_hdr_cipher.len());
                    if probe.starts_with(b"d:") {
                        return derived;
                    }
                }
            }
        }
    }
    b"93dahdkha123asdh".to_vec()
}

pub fn derive_zlsioh_keys(zlsioh_raw: &[u8], libsecsdk_raw: Option<&[u8]>) -> Option<ZlsiohDerivedKeys> {
    if zlsioh_raw.len() < 0x24 || r_u32(zlsioh_raw, 0)? != 0x0003_0601 {
        return None;
    }
    let enc_hdr_len = (r_u32(zlsioh_raw, 4)? as usize).min(24);
    let hdr_slice = if enc_hdr_len > 0 && 8 + enc_hdr_len <= zlsioh_raw.len() {
        &zlsioh_raw[8..8 + enc_hdr_len]
    } else {
        &[][..]
    };
    let master_key = extract_master_key_from_libsecsdk(hdr_slice, libsecsdk_raw);
    if hdr_slice.is_empty() {
        return Some(ZlsiohDerivedKeys {
            master_key,
            decrypted_header_text: String::new(),
            dynamic_section_key: None,
        });
    }

    let hdr_plain = rc4_transform_prefix(&master_key, hdr_slice, enc_hdr_len);
    let hdr_text = String::from_utf8_lossy(&hdr_plain).into_owned();

    // Parse `d:<dynamic_key>` line (e.g. `"d:708533991E212B89\no:1\n"`)
    let mut dynamic_section_key = None;
    for line in hdr_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("d:") {
            let k = rest.trim();
            if !k.is_empty() {
                dynamic_section_key = Some(k.as_bytes().to_vec());
                break;
            }
        }
    }

    Some(ZlsiohDerivedKeys {
        master_key,
        decrypted_header_text: hdr_text.trim().replace('\n', "; "),
        dynamic_section_key,
    })
}
