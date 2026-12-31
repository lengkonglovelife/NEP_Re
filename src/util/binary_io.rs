//! Safe little-endian binary readers, writers, and ULEB128 decoders.

#[inline]
pub fn r_u16(d: &[u8], o: usize) -> Option<u16> {
    let b = d.get(o..o + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub fn r_u32(d: &[u8], o: usize) -> Option<u32> {
    let b = d.get(o..o + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub fn r_i32(d: &[u8], o: usize) -> Option<i32> {
    Some(r_u32(d, o)? as i32)
}

#[inline]
pub fn r_u64(d: &[u8], o: usize) -> Option<u64> {
    let b = d.get(o..o + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
pub fn w_u16(d: &mut [u8], o: usize, val: u16) {
    if let Some(dst) = d.get_mut(o..o + 2) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

#[inline]
pub fn w_u32(d: &mut [u8], o: usize, val: u32) {
    if let Some(dst) = d.get_mut(o..o + 4) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

#[inline]
pub fn w_u64(d: &mut [u8], o: usize, val: u64) {
    if let Some(dst) = d.get_mut(o..o + 8) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

pub fn read_uleb128(d: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut res = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *d.get(pos)?;
        pos += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some((res, pos));
        }
        shift += 7;
    }
    None
}
