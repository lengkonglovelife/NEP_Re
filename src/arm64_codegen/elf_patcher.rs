//! Adaptive ELF64 Native ARM64 De-virtualization Patcher with PC-Relative Fixup Materialization.
//! Injects upgraded native ARM64 machine code into `PT_LOAD[0]` (`0x4f660..0x75ca2`, `157 KB`),
//! materializing exact PC-relative `ADRP + ADD` (for internal `.rodata`/`.data` literals) and
//! `BL #plt_va` (for external libc calls like `fopen`, `fgets`, `sscanf`, `strcpy`, `memset`),
//! and patches each original VM wrapper (`0x8cf8`, `0x91fc`, `0x9a08`) with `B #native_va`!

use crate::arm64_codegen::insn_encoder::EncodedArm64Func;
use crate::nep_vm::decision_tree::ElfVaMapper;
use crate::util::binary_io::w_u32;

#[derive(Debug, Clone)]
pub struct ElfDevirtPatchReport {
    pub patched_elf: Vec<u8>,
    pub injected_pool_bytes: Vec<u8>,
    pub patched_functions: Vec<(String, u64, u64, usize)>, // (name, orig_stub_va, native_code_va, byte_len)
}

pub fn patch_elf_with_upgraded_arm64(
    rebuilt_elf: &[u8],
    encoded_funcs: &[EncodedArm64Func],
    bytecode_pool_start_va: u64,
    bytecode_pool_end_va: u64,
) -> Option<ElfDevirtPatchReport> {
    if encoded_funcs.is_empty() || bytecode_pool_end_va <= bytecode_pool_start_va {
        return None;
    }
    let mapper = ElfVaMapper::parse(rebuilt_elf)?;
    let pool_start_off = mapper.va_to_off(bytecode_pool_start_va)?;
    let pool_capacity = (bytecode_pool_end_va - bytecode_pool_start_va) as usize;

    let mut out = rebuilt_elf.to_vec();
    let mut cursor = 0usize;
    let mut patched_functions = Vec::new();
    let mut patched_origins = std::collections::HashSet::new();
    let mut dedup_code_va: std::collections::HashMap<Vec<u32>, (u64, usize)> =
        std::collections::HashMap::new();

    for ef in encoded_funcs {
        // Deduplicate identical VM blob implementations shared by multiple wrapper stubs (e.g. `0x91fc` & `0x9a08`)
        if let Some(&(existing_va, existing_len)) = dedup_code_va.get(&ef.words) {
            if ef.origin_va > 0 && patched_origins.insert(ef.origin_va) {
                if let Some(stub_off) = mapper.va_to_off(ef.origin_va) {
                    let delta_insns = ((existing_va as i64) - (ef.origin_va as i64)) / 4;
                    if (-0x0200_0000..0x0200_0000).contains(&delta_insns) {
                        let b_insn = 0x1400_0000u32 | ((delta_insns as u32) & 0x03FF_FFFF);
                        w_u32(&mut out, stub_off, b_insn);
                    }
                }
            }
            patched_functions.push((ef.name.clone(), ef.origin_va, existing_va, existing_len));
            continue;
        }

        let aligned = (cursor + 15) & !15;
        while cursor + 4 <= aligned && pool_start_off + cursor + 4 <= out.len() {
            w_u32(&mut out, pool_start_off + cursor, 0xD503_201F);
            cursor += 4;
        }
        let byte_len = ef.words.len() * 4;
        if cursor + byte_len > pool_capacity {
            break;
        }
        let native_va = bytecode_pool_start_va + (cursor as u64);
        let dst_off = pool_start_off + cursor;
        if dst_off + byte_len > out.len() {
            break;
        }

        // Materialize exact PC-relative `ADRP+ADD` and `BL #plt_va` for `native_va`!
        let code_bytes = ef.materialize_bytes_at_va(native_va);
        out[dst_off..dst_off + byte_len].copy_from_slice(&code_bytes);
        dedup_code_va.insert(ef.words.clone(), (native_va, byte_len));

        if ef.origin_va > 0 && patched_origins.insert(ef.origin_va) {
            if let Some(stub_off) = mapper.va_to_off(ef.origin_va) {
                let delta_insns = ((native_va as i64) - (ef.origin_va as i64)) / 4;
                if (-0x0200_0000..0x0200_0000).contains(&delta_insns) {
                    let b_insn = 0x1400_0000u32 | ((delta_insns as u32) & 0x03FF_FFFF);
                    w_u32(&mut out, stub_off, b_insn);
                }
            }
        }

        patched_functions.push((ef.name.clone(), ef.origin_va, native_va, byte_len));
        cursor += byte_len;
    }

    if patched_functions.is_empty() {
        return None;
    }

    let injected_pool_bytes = out[pool_start_off..pool_start_off + cursor].to_vec();

    Some(ElfDevirtPatchReport {
        patched_elf: out,
        injected_pool_bytes,
        patched_functions,
    })
}
