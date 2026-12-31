//! Inline Variable-Length FFI Call/Invoke Prototype Decoder (`0x48284` & `0x4a954` in `libnep.so`).
//! Decodes the inline `TypeDesc` signature stream immediately following `op 0xa4` (`FfiCall`)
//! and `op 0xa5` (`FfiInvoke`) so bytecode traversal never loses synchronization!
//!
//! Layout after opcode byte (`pc + 1`):
//! - `+0x00`: `u32 fixed_param_count`
//! - `+0x04`: `u32 total_arg_count`
//! - `+0x08`: `TypeDesc[total_arg_count]` (each scalar tag `0..=6, 8` is 4B; struct tags `7, 9` are `8B + field_count * TypeDesc`)
//! - `+next`: `TypeDesc` for return type
//! - `+next`: `u32 trailing_abi_flag` (4B, consumed at `0x483d4: add x8, x8, #4`)

use crate::ir::types::IrWidth;
use crate::util::binary_io::r_u32;

#[derive(Debug, Clone)]
pub struct FfiCallProto {
    pub total_insn_bytes: usize,
    pub arg_widths: Vec<IrWidth>,
    pub ret_width: IrWidth,
    pub has_sret_ptr: bool,
}

fn parse_one_typedesc(bc: &[u8], pos: &mut usize, depth: usize) -> Option<(IrWidth, bool)> {
    if depth > 8 || *pos + 4 > bc.len() {
        return None;
    }
    let tag = r_u32(bc, *pos)?;
    *pos += 4;
    match tag {
        0 => Some((IrWidth::Void, false)),
        1 => Some((IrWidth::I8, false)),
        2 => Some((IrWidth::I16, false)),
        3 => Some((IrWidth::I32, false)),
        4 => Some((IrWidth::I64, false)),
        5 => Some((IrWidth::F32, false)),
        6 => Some((IrWidth::Ptr, false)),
        8 => Some((IrWidth::F64, false)),
        7 | 9 => {
            // Composite struct FFI descriptor: `u32 field_count` followed by `field_count` nested TypeDescs
            let field_cnt = r_u32(bc, *pos)? as usize;
            *pos += 4;
            if field_cnt > 64 {
                return None;
            }
            for _ in 0..field_cnt {
                parse_one_typedesc(bc, pos, depth + 1)?;
            }
            // Note: `tag == 9` sets `ffi_type.type = 0x10` (sret buffer popped at `0x483fc`!)
            Some((IrWidth::Ptr, tag == 9))
        }
        _ => None,
    }
}

pub fn decode_inline_ffi_proto(bc: &[u8], op_pc: usize) -> Option<FfiCallProto> {
    if op_pc + 9 > bc.len() {
        return None;
    }
    let fixed_argc = r_u32(bc, op_pc + 1)? as usize;
    let total_argc = r_u32(bc, op_pc + 5)? as usize;
    if total_argc > 32 || fixed_argc > total_argc {
        return None;
    }

    let mut pos = op_pc + 9;
    let mut arg_widths = Vec::with_capacity(total_argc);
    for _ in 0..total_argc {
        let (w, _) = parse_one_typedesc(bc, &mut pos, 0)?;
        arg_widths.push(w);
    }
    let (ret_width, has_sret_ptr) = parse_one_typedesc(bc, &mut pos, 0)?;
    // Trailing 4-byte flag consumed at `0x483d4`
    if pos + 4 > bc.len() {
        return None;
    }
    pos += 4;

    Some(FfiCallProto {
        total_insn_bytes: pos - op_pc,
        arg_widths,
        ret_width,
        has_sret_ptr,
    })
}
