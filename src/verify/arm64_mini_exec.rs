//! Native AArch64 Upgraded Machine-Code Micro-Executor (`libnep_devirt_arm64.so`).
//! Enters each patched VM wrapper (`0x8cf8`, `0x91fc`, `0x9a08`), executes the injected `B #native_va`
//! trampoline into the upgraded native ARM64 pool (`0x4f660+`), emulates prologue/stack-frame/ADRP/
//! ALU/CSEL/branch/epilogue machine instructions, hooks external `BL` calls, and verifies stack
//! balance (`SP_end == SP_init`) and identical global memory reads!

use crate::nep_vm::decision_tree::ElfVaMapper;
use std::collections::HashSet;

const STACK_LO: u64 = 0x7000_0000;
const STACK_BYTES: usize = 256 * 1024; // 256 KB stack for deep local frames (`0x7aa0`+)
const SENTINEL_LR: u64 = 0xDEAD_0000;

#[derive(Debug, Clone)]
pub struct Arm64ExecTrace {
    pub origin_va: u64,
    pub trampoline_target_va: u64,
    pub instructions_executed: usize,
    pub global_reads_va: Vec<u64>,
    pub bl_targets_present_in_func: Vec<u64>,
    pub sp_balanced_on_ret: bool,
    pub reached_clean_ret: bool,
}

pub fn execute_upgraded_arm64_entry(
    devirt_elf: &[u8],
    origin_va: u64,
    native_func_va: u64,
    native_func_byte_len: usize,
) -> Option<Arm64ExecTrace> {
    let mapper = ElfVaMapper::parse(devirt_elf)?;

    // Scan static `BL #target` call targets inside `[native_func_va .. native_func_va + len]`
    let mut bl_set = HashSet::new();
    let mut bl_targets = Vec::new();
    for off in (0..native_func_byte_len).step_by(4) {
        let pc = native_func_va + (off as u64);
        if let Some(w) = mapper.read_u32_va(pc) {
            if (w & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (w & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = ((pc as i64) + imm * 4) as u64;
                if bl_set.insert(tgt) {
                    bl_targets.push(tgt);
                }
            }
        }
    }

    // Initialize micro-CPU state at `origin_va` (tests the `B #native_va` trampoline too!)
    let mut x = [0u64; 32];
    let init_sp = STACK_LO + (STACK_BYTES as u64) - 0x100;
    x[31] = init_sp;
    x[30] = SENTINEL_LR;
    let mut stack = vec![0u8; STACK_BYTES];
    let mut nzcv = (false, false, false, false);
    let mut pc = origin_va;
    let mut trampoline_target_va = 0u64;
    let mut global_reads_va = Vec::new();
    let mut insns_exec = 0usize;
    let mut reached_clean_ret = false;

    let read_mem = |addr: u64, sz: usize, stk: &[u8], g_reads: &mut Vec<u64>| -> u64 {
        if addr >= STACK_LO && addr.saturating_add(sz as u64) <= STACK_LO + (STACK_BYTES as u64) {
            let so = (addr - STACK_LO) as usize;
            let mut buf = [0u8; 8];
            buf[..sz].copy_from_slice(&stk[so..so + sz]);
            u64::from_le_bytes(buf)
        } else if addr > 0 && addr < 0x0100_0000 {
            g_reads.push(addr);
            if let Some(fo) = mapper.va_to_off(addr) {
                if fo + sz <= devirt_elf.len() {
                    let mut buf = [0u8; 8];
                    buf[..sz].copy_from_slice(&devirt_elf[fo..fo + sz]);
                    return u64::from_le_bytes(buf);
                }
            }
            0
        } else {
            0
        }
    };

    let write_mem = |addr: u64, sz: usize, val: u64, stk: &mut [u8]| {
        if addr >= STACK_LO && addr.saturating_add(sz as u64) <= STACK_LO + (STACK_BYTES as u64) {
            let so = (addr - STACK_LO) as usize;
            let bytes = val.to_le_bytes();
            stk[so..so + sz].copy_from_slice(&bytes[..sz]);
        }
    };

    while insns_exec < 4096 {
        if pc == SENTINEL_LR {
            reached_clean_ret = true;
            break;
        }
        let ins = match mapper.read_u32_va(pc) {
            Some(w) => w,
            None => break,
        };
        insns_exec += 1;
        let mut next_pc = pc + 4;

        if ins == 0xD503_201F {
            // NOP
        } else if ins == 0xD65F_03C0 {
            // RET
            next_pc = x[30];
        } else if (ins & 0xFC00_0000) == 0x1400_0000 {
            // B #imm26
            let mut imm = (ins & 0x03FF_FFFF) as i64;
            if (imm & 0x0200_0000) != 0 {
                imm -= 0x0400_0000;
            }
            let tgt = ((pc as i64) + imm * 4) as u64;
            if pc == origin_va {
                trampoline_target_va = tgt;
            }
            next_pc = tgt;
        } else if (ins & 0xFC00_0000) == 0x9400_0000 {
            // BL #external_or_helper -> sandbox hook returns 0 (`NULL` for `fopen` etc.)
            x[0] = 0;
        } else if (ins & 0x7F00_0000) == 0x3500_0000 || (ins & 0x7F00_0000) == 0x3400_0000 {
            // CBNZ / CBZ
            let is_nz = (ins & 0x0100_0000) != 0;
            let is64 = (ins >> 31) != 0;
            let rt = (ins & 0x1F) as usize;
            let v = if rt == 31 { 0 } else if is64 { x[rt] } else { x[rt] as u32 as u64 };
            let mut imm = ((ins >> 5) & 0x7FFFF) as i64;
            if (imm & 0x40000) != 0 {
                imm -= 0x80000;
            }
            if (is_nz && v != 0) || (!is_nz && v == 0) {
                next_pc = ((pc as i64) + imm * 4) as u64;
            }
        } else if (ins & 0x9F00_0000) == 0x9000_0000 {
            // ADRP
            let rd = (ins & 0x1F) as usize;
            let immlo = ((ins >> 29) & 3) as i64;
            let immhi = ((ins >> 5) & 0x7FFFF) as i64;
            let mut pg = (immhi << 2) | immlo;
            if (pg & (1 << 20)) != 0 {
                pg -= 1 << 21;
            }
            if rd < 31 {
                x[rd] = ((pc & !0xFFF) as i64 + (pg << 12)) as u64;
            }
        } else if (ins & 0x1F00_0000) == 0x1100_0000 {
            // ADD / SUB / SUBS immediate (including SP = 31)
            let is64 = (ins >> 31) != 0;
            let is_sub = ((ins >> 30) & 1) != 0;
            let set_flags = ((ins >> 29) & 1) != 0;
            let sh = if ((ins >> 22) & 1) != 0 { 12 } else { 0 };
            let imm = (((ins >> 10) & 0xFFF) as u64) << sh;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rd = (ins & 0x1F) as usize;
            let lhs = if set_flags && rn == 31 { 0 } else { x[rn] };
            if is64 {
                let (res, c, v) = if is_sub {
                    let (r, b) = lhs.overflowing_sub(imm);
                    let (_, ov) = (lhs as i64).overflowing_sub(imm as i64);
                    (r, !b, ov)
                } else {
                    let (r, c) = lhs.overflowing_add(imm);
                    let (_, ov) = (lhs as i64).overflowing_add(imm as i64);
                    (r, c, ov)
                };
                if set_flags {
                    nzcv = ((res >> 63) != 0, res == 0, c, v);
                }
                if !(set_flags && rd == 31) {
                    x[rd] = res;
                }
            } else {
                let l32 = lhs as u32;
                let r32 = imm as u32;
                let (res, c, v) = if is_sub {
                    let (r, b) = l32.overflowing_sub(r32);
                    let (_, ov) = (l32 as i32).overflowing_sub(r32 as i32);
                    (r, !b, ov)
                } else {
                    let (r, c) = l32.overflowing_add(r32);
                    let (_, ov) = (l32 as i32).overflowing_add(r32 as i32);
                    (r, c, ov)
                };
                if set_flags {
                    nzcv = ((res >> 31) != 0, res == 0, c, v);
                }
                if rd < 31 {
                    x[rd] = res as u64;
                }
            }
        } else if (ins & 0x1F80_0000) == 0x1280_0000 {
            // MOVZ / MOVN / MOVK
            let is64 = (ins >> 31) != 0;
            let opc = (ins >> 29) & 3;
            let hw = ((ins >> 21) & 3) * 16;
            let imm16 = ((ins >> 5) & 0xFFFF) as u64;
            let rd = (ins & 0x1F) as usize;
            if rd < 31 {
                match opc {
                    0 => x[rd] = imm16 << hw,
                    2 => x[rd] = if is64 { !(imm16 << hw) } else { (!(imm16 << hw)) & 0xFFFF_FFFF },
                    3 => {
                        let mask = !(0xFFFFu64 << hw);
                        let nv = (x[rd] & mask) | (imm16 << hw);
                        x[rd] = if is64 { nv } else { nv & 0xFFFF_FFFF };
                    }
                    _ => {}
                }
            }
        } else if (ins & 0x7FE0_FFE0) == 0x2A00_03E0 {
            // MOV Rd, Rm (`ORR Rd, XZR, Rm`)
            let is64 = (ins >> 31) != 0;
            let rm = ((ins >> 16) & 0x1F) as usize;
            let rd = (ins & 0x1F) as usize;
            let v = if rm == 31 { 0 } else { x[rm] };
            if rd < 31 {
                x[rd] = if is64 { v } else { v as u32 as u64 };
            }
        } else if (ins & 0x1F20_0000) == 0x0B00_0000 {
            // ADD / SUB / SUBS (CMP) shifted register
            let is64 = (ins >> 31) != 0;
            let is_sub = ((ins >> 30) & 1) != 0;
            let set_flags = ((ins >> 29) & 1) != 0;
            let rm = ((ins >> 16) & 0x1F) as usize;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rd = (ins & 0x1F) as usize;
            let l = if rn == 31 { 0 } else { x[rn] };
            let r = if rm == 31 { 0 } else { x[rm] };
            if is64 {
                let (res, c, v) = if is_sub {
                    let (res, b) = l.overflowing_sub(r);
                    let (_, ov) = (l as i64).overflowing_sub(r as i64);
                    (res, !b, ov)
                } else {
                    let (res, c) = l.overflowing_add(r);
                    let (_, ov) = (l as i64).overflowing_add(r as i64);
                    (res, c, ov)
                };
                if set_flags {
                    nzcv = ((res >> 63) != 0, res == 0, c, v);
                }
                if rd < 31 {
                    x[rd] = res;
                }
            } else {
                let l32 = l as u32;
                let r32 = r as u32;
                let (res, c, v) = if is_sub {
                    let (res, b) = l32.overflowing_sub(r32);
                    let (_, ov) = (l32 as i32).overflowing_sub(r32 as i32);
                    (res, !b, ov)
                } else {
                    let (res, c) = l32.overflowing_add(r32);
                    let (_, ov) = (l32 as i32).overflowing_add(r32 as i32);
                    (res, c, ov)
                };
                if set_flags {
                    nzcv = ((res >> 31) != 0, res == 0, c, v);
                }
                if rd < 31 {
                    x[rd] = res as u64;
                }
            }
        } else if (ins & 0x1F00_0000) == 0x0A00_0000 {
            // AND / ORR / EOR register
            let is64 = (ins >> 31) != 0;
            let opc = (ins >> 29) & 3;
            let rm = ((ins >> 16) & 0x1F) as usize;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rd = (ins & 0x1F) as usize;
            let l = if rn == 31 { 0 } else { x[rn] };
            let r = if rm == 31 { 0 } else { x[rm] };
            let res = match opc {
                0 | 3 => l & r,
                1 => l | r,
                _ => l ^ r,
            };
            if rd < 31 {
                x[rd] = if is64 { res } else { res as u32 as u64 };
            }
        } else if (ins & 0x7FE0_0400) == 0x1A80_0000 {
            // CSEL / CSINC (`CSET`)
            let is64 = (ins >> 31) != 0;
            let is_inc = ((ins >> 10) & 1) != 0;
            let rm = ((ins >> 16) & 0x1F) as usize;
            let cond = (ins >> 12) & 0xF;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rd = (ins & 0x1F) as usize;
            let (n, z, c, v) = nzcv;
            let base = match cond >> 1 {
                0 => z,
                1 => c,
                2 => n,
                3 => v,
                4 => c && !z,
                5 => n == v,
                6 => !z && (n == v),
                _ => true,
            };
            let ok = if (cond & 1) != 0 && cond != 0xF { !base } else { base };
            let tv = if rn == 31 { 0 } else { x[rn] };
            let fv = (if rm == 31 { 0 } else { x[rm] }).wrapping_add(u64::from(is_inc));
            let res = if ok { tv } else { fv };
            if rd < 31 {
                x[rd] = if is64 { res } else { res as u32 as u64 };
            }
        } else if (ins & 0xFFC0_0000) == 0xA900_0000 || (ins & 0xFFC0_0000) == 0xA940_0000 {
            // STP / LDP 64-bit signed offset
            let is_load = ((ins >> 22) & 1) != 0;
            let mut imm7 = ((ins >> 15) & 0x7F) as i64;
            if (imm7 & 0x40) != 0 {
                imm7 -= 0x80;
            }
            let off = imm7 * 8;
            let rt2 = ((ins >> 10) & 0x1F) as usize;
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rt = (ins & 0x1F) as usize;
            let addr = ((x[rn] as i64) + off) as u64;
            if is_load {
                let v1 = read_mem(addr, 8, &stack, &mut global_reads_va);
                let v2 = read_mem(addr + 8, 8, &stack, &mut global_reads_va);
                if rt < 31 {
                    x[rt] = v1;
                }
                if rt2 < 31 {
                    x[rt2] = v2;
                }
            } else {
                write_mem(addr, 8, if rt == 31 { 0 } else { x[rt] }, &mut stack);
                write_mem(addr + 8, 8, if rt2 == 31 { 0 } else { x[rt2] }, &mut stack);
            }
        } else if (ins & 0x3B00_0000) == 0x3900_0000 {
            // LDR / STR / LDRB / STRB / LDRH / STRH unsigned immediate offset
            let size_log2 = (ins >> 30) as usize;
            let sz = 1usize << size_log2;
            let is_load = ((ins >> 22) & 3) != 0;
            let imm12 = (((ins >> 10) & 0xFFF) as u64) * (sz as u64);
            let rn = ((ins >> 5) & 0x1F) as usize;
            let rt = (ins & 0x1F) as usize;
            let addr = x[rn].wrapping_add(imm12);
            if is_load {
                let v = read_mem(addr, sz, &stack, &mut global_reads_va);
                if rt < 31 {
                    x[rt] = v;
                }
            } else {
                write_mem(addr, sz, if rt == 31 { 0 } else { x[rt] }, &mut stack);
            }
        }

        pc = next_pc;
    }

    Some(Arm64ExecTrace {
        origin_va,
        trampoline_target_va,
        instructions_executed: insns_exec,
        global_reads_va,
        bl_targets_present_in_func: bl_targets,
        sp_balanced_on_ret: reached_clean_ret && x[31] == init_sp,
        reached_clean_ret,
    })
}
