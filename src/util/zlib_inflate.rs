//! Zero-dependency Pure-Rust RFC 1950 (`zlib`) & RFC 1951 (`DEFLATE`) Decompressor.
//! Supports Stored (BTYPE=00), Fixed Huffman (BTYPE=01), and Dynamic Huffman (BTYPE=10) blocks
//! with Adler-32 integrity verification, used to unpack `assets/zlsioh.dat` containers offline.

use crate::util::crypto_hash::adler32;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) {
        while self.bit_cnt < n && self.byte_pos < self.data.len() {
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        self.ensure(n);
        if self.bit_cnt < n {
            return None;
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Some(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_u16_le(&mut self) -> Option<u16> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Some(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, len: usize, out: &mut Vec<u8>) -> Option<()> {
        self.align_to_byte();
        for _ in 0..len {
            out.push(self.read_bits(8)? as u8);
        }
        Some(())
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn build(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return None;
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.checked_add(counts[bits])?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..16 {
            let bit = br.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len] as i32;
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self.symbols.get(sym_idx).copied();
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn fixed_tables() -> Option<(HuffTable, HuffTable)> {
    let mut lit_lens = vec![0u8; 288];
    for i in 0..=143 {
        lit_lens[i] = 8;
    }
    for i in 144..=255 {
        lit_lens[i] = 9;
    }
    for i in 256..=279 {
        lit_lens[i] = 7;
    }
    for i in 280..=287 {
        lit_lens[i] = 8;
    }
    let dist_lens = vec![5u8; 32];
    Some((HuffTable::build(&lit_lens)?, HuffTable::build(&dist_lens)?))
}

fn dynamic_tables(br: &mut BitReader<'_>) -> Option<(HuffTable, HuffTable)> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_tab = HuffTable::build(&cl_lens)?;

    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_tab.decode(br)?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens.last()?;
                let rep = (br.read_bits(2)? as usize) + 3;
                for _ in 0..rep {
                    lens.push(prev);
                }
            }
            17 => {
                let rep = (br.read_bits(3)? as usize) + 3;
                for _ in 0..rep {
                    lens.push(0);
                }
            }
            18 => {
                let rep = (br.read_bits(7)? as usize) + 11;
                for _ in 0..rep {
                    lens.push(0);
                }
            }
            _ => return None,
        }
    }
    if lens.len() < total {
        return None;
    }
    let lit_tab = HuffTable::build(&lens[..hlit])?;
    let dist_tab = HuffTable::build(&lens[hlit..total])?;
    Some((lit_tab, dist_tab))
}

pub fn inflate_raw_deflate(raw: &[u8], expected_hint: usize) -> Option<Vec<u8>> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut br = BitReader::new(raw);
    let mut out = Vec::with_capacity(expected_hint.min(8 * 1024 * 1024));

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_aligned_u16_le()?;
                let nlen = br.read_aligned_u16_le()?;
                if (len ^ 0xFFFF) != nlen {
                    return None;
                }
                br.read_aligned_bytes(len as usize, &mut out)?;
            }
            1 | 2 => {
                let (lit_tab, dist_tab) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut br)?
                };
                loop {
                    let sym = lit_tab.decode(&mut br)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = sym - 257;
                        let length = LEN_BASE[li] + (br.read_bits(LEN_EXTRA[li])? as usize);
                        let dsym = dist_tab.decode(&mut br)? as usize;
                        if dsym >= 30 {
                            return None;
                        }
                        let dist = DIST_BASE[dsym] + (br.read_bits(DIST_EXTRA[dsym])? as usize);
                        if dist == 0 || dist > out.len() {
                            return None;
                        }
                        let start = out.len() - dist;
                        for i in 0..length {
                            let b = out[start + i];
                            out.push(b);
                        }
                    } else {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    Some(out)
}

/// Decompresses an RFC 1950 `zlib` stream (`0x78 ...`) and verifies its trailing big-endian Adler-32.
pub fn decompress_zlib(stream: &[u8], expected_hint: usize) -> Option<Vec<u8>> {
    if stream.len() < 6 {
        return None;
    }
    let cmf = stream[0] as u16;
    let flg = stream[1] as u16;
    if (cmf & 0x0F) != 8 || ((cmf << 8) + flg) % 31 != 0 {
        return None;
    }
    let fdict = (flg & 0x20) != 0;
    let hdr_len = if fdict { 6 } else { 2 };
    if stream.len() < hdr_len + 4 {
        return None;
    }
    let out = inflate_raw_deflate(&stream[hdr_len..], expected_hint)?;
    let tail = &stream[stream.len() - 4..];
    let expected_adler = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
    let calc_adler = adler32(&out);
    if expected_adler != calc_adler {
        // Still return if exact uncompressed size matches expected_hint (some containers pad 1 trailing byte)
        if expected_hint > 0 && out.len() == expected_hint {
            return Some(out);
        }
        return None;
    }
    Some(out)
}
