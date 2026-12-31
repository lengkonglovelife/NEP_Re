//! Bounded AArch64 Micro-Emulator for OLLVM / Hikari String Decryption (`.datadiv_decode*` / `.cd*`).
//! Applies `R_AARCH64_RELATIVE` relocations to an in-memory image, locates all OLLVM string
//! decoder init functions (via symbol names `.datadiv_decode*`/`.cd*` and `DT_INIT_ARRAY`),
//! executes them safely in a sandboxed register/stack/RW-segment state (with BCF `x.N`/`y.N`
//! globals zero-initialized so opaque predicates evaluate to their true path), and writes the
//! decrypted plaintext strings directly back into the output ELF binary.

use crate::util::binary_io::{r_u16, r_u32, r_u64};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct DecryptedStringEntry {
    pub va: u64,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct OllvmStringDecryptReport {
    pub patched_elf: Vec<u8>,
    pub executed_decoders: usize,
    pub modified_bytes_count: usize,
    pub recovered_strings: Vec<DecryptedStringEntry>,
    pub candidate_key_blobs: Vec<Vec<u8>>,
}

struct A64MicroCpu {
    x: [u64; 32], // x[31] used as SP
    nzcv: (bool, bool, bool, bool),
    stack: Vec<u8>,
    heap: Vec<u8>,
    heap_cursor: usize,
}

const STACK_BASE: u64 = 0x7FFF_0000;
const STACK_SIZE: usize = 0x10000;
const TPIDR_FAKE: u64 = 0x7FFE_0000;
const HEAP_BASE: u64 = 0x6000_0000;
const HEAP_SIZE: usize = 0x40000;

impl A64MicroCpu {
    fn new() -> Self {
        let mut x = [0u64; 32];
        x[31] = STACK_BASE + (STACK_SIZE as u64) - 0x200; // SP
        x[30] = 0xDEAD_BEE0; // LR sentinel
        Self {
            x,
            nzcv: (false, false, false, false),
            stack: vec![0u8; STACK_SIZE],
            heap: vec![0u8; HEAP_SIZE],
            heap_cursor: 0x100,
        }
    }

    fn alloc_heap(&mut self, sz: usize) -> Option<u64> {
        let aligned = (sz.max(16) + 15) & !15;
        if self.heap_cursor + aligned > self.heap.len() {
            return None;
        }
        let ptr = HEAP_BASE + (self.heap_cursor as u64);
        self.heap_cursor += aligned;
        Some(ptr)
    }

    fn read_sandbox(&self, vmem: &[u8], addr: u64, dst: &mut [u8]) -> bool {
        let sz = dst.len();
        if addr == TPIDR_FAKE + 0x28 && sz == 8 {
            dst.copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
            return true;
        }
        if addr >= STACK_BASE
            && addr
                .checked_add(sz as u64)
                .is_some_and(|end| end <= STACK_BASE + (STACK_SIZE as u64))
        {
            let so = (addr - STACK_BASE) as usize;
            dst.copy_from_slice(&self.stack[so..so + sz]);
            return true;
        }
        if addr >= HEAP_BASE
            && addr
                .checked_add(sz as u64)
                .is_some_and(|end| end <= HEAP_BASE + (HEAP_SIZE as u64))
        {
            let ho = (addr - HEAP_BASE) as usize;
            dst.copy_from_slice(&self.heap[ho..ho + sz]);
            return true;
        }
        if usize::try_from(addr)
            .ok()
            .and_then(|vo| vo.checked_add(sz))
            .is_some_and(|end| end <= vmem.len())
        {
            let vo = addr as usize;
            dst.copy_from_slice(&vmem[vo..vo + sz]);
            return true;
        }
        false
    }

    fn write_sandbox<F>(
        &mut self,
        vmem: &mut [u8],
        addr: u64,
        src: &[u8],
        is_rw: F,
        wrote_rw: &mut bool,
    ) -> bool
    where
        F: Fn(u64, u64) -> bool,
    {
        let sz = src.len();
        if addr >= STACK_BASE
            && addr
                .checked_add(sz as u64)
                .is_some_and(|end| end <= STACK_BASE + (STACK_SIZE as u64))
        {
            let so = (addr - STACK_BASE) as usize;
            self.stack[so..so + sz].copy_from_slice(src);
            return true;
        }
        if addr >= HEAP_BASE
            && addr
                .checked_add(sz as u64)
                .is_some_and(|end| end <= HEAP_BASE + (HEAP_SIZE as u64))
        {
            let ho = (addr - HEAP_BASE) as usize;
            self.heap[ho..ho + sz].copy_from_slice(src);
            return true;
        }
        if is_rw(addr, sz as u64)
            && usize::try_from(addr)
                .ok()
                .and_then(|vo| vo.checked_add(sz))
                .is_some_and(|end| end <= vmem.len())
        {
            let vo = addr as usize;
            vmem[vo..vo + sz].copy_from_slice(src);
            *wrote_rw = true;
            return true;
        }
        false
    }

    #[inline]
    fn get_x(&self, r: usize) -> u64 {
        if r == 31 { 0 } else { self.x[r] }
    }

    #[inline]
    fn get_x_or_sp(&self, r: usize) -> u64 {
        self.x[r]
    }

    #[inline]
    fn set_x(&mut self, r: usize, v: u64) {
        if r < 31 {
            self.x[r] = v;
        }
    }

    #[inline]
    fn set_x_or_sp(&mut self, r: usize, v: u64) {
        self.x[r] = v;
    }

    #[inline]
    fn set_w(&mut self, r: usize, v: u32) {
        if r < 31 {
            self.x[r] = v as u64;
        }
    }

    fn eval_cond(&self, cond: u32) -> bool {
        let (n, z, c, v) = self.nzcv;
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
        if (cond & 1) != 0 && cond != 0xF {
            !base
        } else {
            base
        }
    }
}

fn decode_bitmask_imm(n: u32, imms: u32, immr: u32, bits: u32) -> Option<u64> {
    let len = if n == 1 {
        6
    } else {
        let not_imms = (!imms) & 0x3F;
        if not_imms == 0 {
            return None;
        }
        31 - not_imms.leading_zeros()
    };
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let welem = if esize == 64 {
        u64::MAX >> (63 - s)
    } else {
        (1u64 << (s + 1)) - 1
    };
    let r_mod = r % esize;
    let rotated = if esize == 64 {
        welem.rotate_right(r_mod)
    } else {
        let mask = (1u64 << esize) - 1;
        ((welem >> r_mod) | (welem << (esize - r_mod))) & mask
    };
    let mut rep = 0u64;
    let mut pos = 0;
    while pos < bits {
        rep |= rotated << pos;
        pos += esize;
    }
    if bits == 32 {
        Some(rep & 0xFFFF_FFFF)
    } else {
        Some(rep)
    }
}

fn set_flags_add32(cpu: &mut A64MicroCpu, a: u32, b: u32, carry_in: u32) -> u32 {
    let sum64 = (a as u64) + (b as u64) + (carry_in as u64);
    let res = sum64 as u32;
    let n = (res & 0x8000_0000) != 0;
    let z = res == 0;
    let c = sum64 > 0xFFFF_FFFF;
    let v = ((!(a ^ b)) & (a ^ res) & 0x8000_0000) != 0;
    cpu.nzcv = (n, z, c, v);
    res
}

fn set_flags_add64(cpu: &mut A64MicroCpu, a: u64, b: u64, carry_in: u64) -> u64 {
    let (s1, c1) = a.overflowing_add(b);
    let (res, c2) = s1.overflowing_add(carry_in);
    let n = (res >> 63) != 0;
    let z = res == 0;
    let c = c1 || c2;
    let v = ((!(a ^ b)) & (a ^ res) & (1u64 << 63)) != 0;
    cpu.nzcv = (n, z, c, v);
    res
}

pub fn decrypt_ollvm_strings(raw: &[u8]) -> Option<OllvmStringDecryptReport> {
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || r_u16(raw, 18) != Some(183) {
        return None;
    }

    let e_phoff = r_u64(raw, 32)? as usize;
    let e_phentsize = r_u16(raw, 54)? as usize;
    let e_phnum = r_u16(raw, 56)? as usize;

    let mut loads: Vec<(u64, u64, u64, u64, u32)> = Vec::new();
    let mut dyn_seg: Option<(u64, u64)> = None;
    let mut max_va_end = 0u64;

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + e_phentsize > raw.len() {
            break;
        }
        let p_type = r_u32(raw, off)?;
        let p_flags = r_u32(raw, off + 4)?;
        let p_offset = r_u64(raw, off + 8)?;
        let p_vaddr = r_u64(raw, off + 16)?;
        let p_filesz = r_u64(raw, off + 32)?;
        let p_memsz = r_u64(raw, off + 40)?;
        if p_type == 1 {
            loads.push((p_offset, p_vaddr, p_filesz, p_memsz, p_flags));
            max_va_end = max_va_end.max(p_vaddr + p_memsz);
        } else if p_type == 2 {
            dyn_seg = Some((p_offset, p_filesz));
        }
    }

    if max_va_end == 0 || max_va_end > 32 * 1024 * 1024 {
        return None; // Only micro-emulate normal-sized SDK SOs (<= 32MB)
    }

    // Build flat virtual memory image
    let mut vmem = vec![0u8; (max_va_end as usize) + 64];
    for &(po, pv, pfs, _, _) in &loads {
        let s = po as usize;
        let e = s.saturating_add(pfs as usize).min(raw.len());
        if e > s {
            let dst = pv as usize;
            vmem[dst..dst + (e - s)].copy_from_slice(&raw[s..e]);
        }
    }

    // Parse PT_DYNAMIC for RELA, SYMTAB, STRTAB, INIT_ARRAY
    let (doff, dsz) = dyn_seg?;
    let mut dt_strtab = 0u64;
    let mut dt_strsz = 0u64;
    let mut dt_symtab = 0u64;
    let mut dt_rela = 0u64;
    let mut dt_relasz = 0u64;
    let mut dt_jmprel = 0u64;
    let mut dt_pltrelsz = 0u64;
    let mut dt_init_array = 0u64;
    let mut dt_init_arraysz = 0u64;

    let mut p = doff as usize;
    let dend = (doff + dsz).min(raw.len() as u64) as usize;
    while p + 16 <= dend {
        let tag = r_u64(raw, p).unwrap_or(0);
        let val = r_u64(raw, p + 8).unwrap_or(0);
        if tag == 0 {
            break;
        }
        match tag {
            2 => dt_pltrelsz = val,
            5 => dt_strtab = val,
            6 => dt_symtab = val,
            7 => dt_rela = val,
            8 => dt_relasz = val,
            10 => dt_strsz = val,
            23 => dt_jmprel = val,
            25 => dt_init_array = val,
            27 => dt_init_arraysz = val,
            _ => {}
        }
        p += 16;
    }

    // Build PLT stub VA -> imported symbol name map & GOT.PLT synthetic hooks (`0x5000_0000 + slot*8`)
    let mut plt_hooks: HashMap<u64, String> = HashMap::new();
    if dt_jmprel > 0 && dt_pltrelsz > 0 && dt_symtab > 0 && dt_strtab > 0 {
        let plt_base_va = (dt_jmprel + dt_pltrelsz + 15) & !15;
        let slots = (dt_pltrelsz / 24) as usize;
        let str_s = dt_strtab as usize;
        let str_e = str_s.saturating_add(dt_strsz as usize).min(vmem.len());
        for slot in 0..slots {
            let rp = (dt_jmprel as usize) + slot * 24;
            if rp + 24 > vmem.len() {
                break;
            }
            let r_off = r_u64(&vmem, rp).unwrap_or(0) as usize;
            let r_info = r_u64(&vmem, rp + 8).unwrap_or(0);
            let sym_idx = (r_info >> 32) as usize;
            let sp = (dt_symtab as usize) + sym_idx * 24;
            if sp + 24 <= vmem.len() {
                let st_name = r_u32(&vmem, sp).unwrap_or(0) as usize;
                if str_s + st_name < str_e {
                    let slice = &vmem[str_s + st_name..str_e];
                    let nul = slice.iter().position(|&b| b == 0).unwrap_or(0);
                    let nm = String::from_utf8_lossy(&slice[..nul]).into_owned();
                    let slot_va = plt_base_va + 32 + (slot as u64) * 16;
                    let synth_va = 0x5000_0000u64 + (slot as u64) * 8;
                    plt_hooks.insert(slot_va, nm.clone());
                    plt_hooks.insert(synth_va, nm);
                    if r_off + 8 <= vmem.len() {
                        vmem[r_off..r_off + 8].copy_from_slice(&synth_va.to_le_bytes());
                    }
                }
            }
        }
    }

    // Apply R_AARCH64_RELATIVE (1027), R_AARCH64_ABS64 (257), and R_AARCH64_GLOB_DAT (1025)
    // relocations into vmem (essential for `.init_array` `.cd*` pointers and GOT pointers to `.data` string buffers!)
    if dt_rela > 0 && dt_relasz > 0 {
        let mut rp = dt_rela as usize;
        let rend = rp.saturating_add(dt_relasz as usize).min(vmem.len());
        while rp + 24 <= rend {
            let r_off = r_u64(&vmem, rp).unwrap_or(0) as usize;
            let r_info = r_u64(&vmem, rp + 8).unwrap_or(0);
            let r_add = r_u64(&vmem, rp + 16).unwrap_or(0);
            let r_type = (r_info & 0xFFFF_FFFF) as u32;
            if r_off + 8 <= vmem.len() {
                if r_type == 1027 {
                    vmem[r_off..r_off + 8].copy_from_slice(&r_add.to_le_bytes());
                } else if (r_type == 257 || r_type == 1025) && dt_symtab > 0 {
                    let sym_idx = (r_info >> 32) as usize;
                    let sp = (dt_symtab as usize).saturating_add(sym_idx * 24);
                    if sp + 24 <= vmem.len() {
                        let st_shndx = r_u16(&vmem, sp + 6).unwrap_or(0);
                        let st_val = r_u64(&vmem, sp + 8).unwrap_or(0);
                        if st_shndx != 0 && st_val > 0 {
                            let target = st_val.wrapping_add(r_add);
                            vmem[r_off..r_off + 8].copy_from_slice(&target.to_le_bytes());
                        }
                    }
                }
            }
            rp += 24;
        }
    }

    // Collect candidate decoder entry VAs from `.datadiv_decode*` / `.cd*` symbols AND `DT_INIT_ARRAY`
    let mut decoder_vas: Vec<u64> = Vec::new();
    if dt_symtab > 0 && dt_strtab > 0 && dt_strsz > 0 {
        let str_s = dt_strtab as usize;
        let str_e = str_s.saturating_add(dt_strsz as usize).min(vmem.len());
        let max_syms = if dt_strtab > dt_symtab {
            ((dt_strtab - dt_symtab) / 24) as usize
        } else {
            10_000
        }
        .min(30_000);
        for si in 1..max_syms {
            let sp = (dt_symtab as usize) + si * 24;
            if sp + 24 > vmem.len() {
                break;
            }
            let st_name = r_u32(&vmem, sp).unwrap_or(0) as usize;
            let st_shndx = r_u16(&vmem, sp + 6).unwrap_or(0);
            let st_val = r_u64(&vmem, sp + 8).unwrap_or(0);
            if st_shndx != 0 && st_val > 0 && str_s + st_name < str_e {
                let slice = &vmem[str_s + st_name..str_e];
                let nul = slice.iter().position(|&b| b == 0).unwrap_or(0);
                let nm = String::from_utf8_lossy(&slice[..nul]);
                if nm.contains("datadiv_decode") || nm.starts_with(".cd") {
                    if !decoder_vas.contains(&st_val) {
                        decoder_vas.push(st_val);
                    }
                }
            }
        }
    }

    if dt_init_array > 0 && dt_init_arraysz > 0 {
        let cnt = (dt_init_arraysz / 8) as usize;
        for i in 0..cnt.min(128) {
            let pos = (dt_init_array as usize) + i * 8;
            if let Some(fn_va) = r_u64(&vmem, pos) {
                if fn_va > 0 && (fn_va as usize) + 4 <= vmem.len() && !decoder_vas.contains(&fn_va)
                {
                    decoder_vas.push(fn_va);
                }
            }
        }
    }

    if decoder_vas.is_empty() {
        return None;
    }

    let vmem_before = vmem.clone();
    let rw_ranges: Vec<(u64, u64)> = loads
        .iter()
        .filter(|x| (x.4 & 2) != 0 && (x.4 & 1) == 0)
        .map(|x| (x.1, x.1 + x.3))
        .collect();
    let exec_ranges: Vec<(u64, u64)> = loads
        .iter()
        .filter(|x| (x.4 & 1) != 0)
        .map(|x| (x.1, x.1 + x.2))
        .collect();

    let is_exec_va = |va: u64| -> bool { exec_ranges.iter().any(|&(s, e)| va >= s && va + 4 <= e) };
    let is_rw_va = |va: u64, sz: u64| -> bool {
        rw_ranges.iter().any(|&(s, e)| va >= s && va + sz <= e)
    };

    let mut executed_decoders = 0usize;
    let mut harvested_heap_strings: Vec<DecryptedStringEntry> = Vec::new();
    let mut candidate_key_blobs: Vec<Vec<u8>> = Vec::new();

    for start_va in decoder_vas {
        if !is_exec_va(start_va) {
            continue;
        }
        let snapshot = vmem.clone();
        let mut cpu = A64MicroCpu::new();
        let mut pc = start_va;
        let mut ok_finish = false;
        let mut wrote_rw = false;
        let mut used_heap = false;

        for _step in 0..250_000usize {
            if pc == 0xDEAD_BEE0 {
                ok_finish = true;
                break;
            }
            // Intercept PLT / GOT.PLT libc & C++ allocator / string calls!
            if let Some(sym) = plt_hooks.get(&pc) {
                let ret_lr = cpu.get_x(30);
                match sym.as_str() {
                    "malloc" | "_Znwm" | "_Znam" => {
                        let sz = (cpu.get_x(0) as usize).min(16384);
                        if let Some(hptr) = cpu.alloc_heap(sz) {
                            cpu.set_x(0, hptr);
                            used_heap = true;
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    "calloc" => {
                        let sz = (cpu.get_x(0) as usize)
                            .saturating_mul(cpu.get_x(1) as usize)
                            .min(16384);
                        if let Some(hptr) = cpu.alloc_heap(sz) {
                            cpu.set_x(0, hptr);
                            used_heap = true;
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    "_ZNSt12__node_alloc11_M_allocateERm" => {
                        // STLport / Gabi++ node_alloc::_M_allocate(size_t& n)
                        let ref_addr = cpu.get_x(0);
                        let mut b = [0u8; 8];
                        let sz = if cpu.read_sandbox(&vmem, ref_addr, &mut b) {
                            (u64::from_le_bytes(b) as usize).min(16384)
                        } else {
                            256
                        };
                        if let Some(hptr) = cpu.alloc_heap(sz) {
                            cpu.set_x(0, hptr);
                            used_heap = true;
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    "free"
                    | "_ZdlPv"
                    | "_ZdaPv"
                    | "_ZNSt12__node_alloc13_M_deallocateEPvm"
                    | "__cxa_atexit"
                    | "pthread_mutex_lock"
                    | "pthread_mutex_unlock" => {
                        cpu.set_x(0, 0);
                        pc = ret_lr;
                        continue;
                    }
                    "memcpy" | "memmove" => {
                        let dst = cpu.get_x(0);
                        let src = cpu.get_x(1);
                        let len = (cpu.get_x(2) as usize).min(8192);
                        let mut tmp = vec![0u8; len];
                        if len == 0
                            || (cpu.read_sandbox(&vmem, src, &mut tmp)
                                && cpu.write_sandbox(&mut vmem, dst, &tmp, &is_rw_va, &mut wrote_rw))
                        {
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    "memset" => {
                        let dst = cpu.get_x(0);
                        let val = (cpu.get_x(1) & 0xFF) as u8;
                        let len = (cpu.get_x(2) as usize).min(8192);
                        let tmp = vec![val; len];
                        if len == 0
                            || cpu.write_sandbox(&mut vmem, dst, &tmp, &is_rw_va, &mut wrote_rw)
                        {
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    "strlen" => {
                        let mut sptr = cpu.get_x(0);
                        let mut slen = 0u64;
                        let mut ch = [0u8; 1];
                        while slen < 4096 && cpu.read_sandbox(&vmem, sptr, &mut ch) {
                            if ch[0] == 0 {
                                break;
                            }
                            slen += 1;
                            sptr += 1;
                        }
                        cpu.set_x(0, slen);
                        pc = ret_lr;
                        continue;
                    }
                    "strcpy" => {
                        let mut dst = cpu.get_x(0);
                        let orig_dst = dst;
                        let mut src = cpu.get_x(1);
                        let mut ch = [0u8; 1];
                        let mut ok = true;
                        for _ in 0..4096 {
                            if !cpu.read_sandbox(&vmem, src, &mut ch)
                                || !cpu.write_sandbox(&mut vmem, dst, &ch, &is_rw_va, &mut wrote_rw)
                            {
                                ok = false;
                                break;
                            }
                            if ch[0] == 0 {
                                break;
                            }
                            src += 1;
                            dst += 1;
                        }
                        if ok {
                            cpu.set_x(0, orig_dst);
                            pc = ret_lr;
                            continue;
                        }
                        break;
                    }
                    _ => break,
                }
            }
            if !is_exec_va(pc) {
                break;
            }
            let ins = match r_u32(&vmem, pc as usize) {
                Some(w) => w,
                None => break,
            };

            // NOP / PACIASP / AUTIASP / BTI hints
            if ins == 0xD503_201F || (ins & 0xFFFF_F01F) == 0xD503_201F {
                pc += 4;
                continue;
            }
            // MRS Xt, TPIDR_EL0 (stack canary base)
            if (ins & 0xFFFF_FFE0) == 0xD53B_D040 {
                let rt = (ins & 0x1F) as usize;
                cpu.set_x(rt, TPIDR_FAKE);
                pc += 4;
                continue;
            }
            // RET Rn
            if (ins & 0xFFFF_FC1F) == 0xD65F_0000 {
                let rn = ((ins >> 5) & 0x1F) as usize;
                pc = cpu.get_x(rn);
                continue;
            }
            // BR / BLR Rn
            if (ins & 0xFFDF_FC1F) == 0xD61F_0000 {
                let is_blr = ((ins >> 21) & 1) != 0;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let tgt = cpu.get_x(rn);
                if is_blr {
                    cpu.set_x(30, pc + 4);
                }
                pc = tgt;
                continue;
            }
            // B / BL imm26
            if (ins & 0x7C00_0000) == 0x1400_0000 {
                let is_bl = (ins >> 31) != 0;
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = (pc as i64 + imm * 4) as u64;
                if is_bl {
                    cpu.set_x(30, pc + 4);
                }
                pc = tgt;
                continue;
            }
            // B.cond
            if (ins & 0xFF00_0010) == 0x5400_0000 {
                let cond = ins & 0xF;
                let mut imm = ((ins >> 5) & 0x7FFFF) as i64;
                if (imm & 0x40000) != 0 {
                    imm -= 0x80000;
                }
                if cpu.eval_cond(cond) {
                    pc = (pc as i64 + imm * 4) as u64;
                } else {
                    pc += 4;
                }
                continue;
            }
            // CBZ / CBNZ
            if (ins & 0x7E00_0000) == 0x3400_0000 {
                let sf = (ins >> 31) != 0;
                let is_nz = ((ins >> 24) & 1) != 0;
                let rt = (ins & 0x1F) as usize;
                let mut imm = ((ins >> 5) & 0x7FFFF) as i64;
                if (imm & 0x40000) != 0 {
                    imm -= 0x80000;
                }
                let val = if sf {
                    cpu.get_x(rt)
                } else {
                    cpu.get_x(rt) as u32 as u64
                };
                if (val != 0) == is_nz {
                    pc = (pc as i64 + imm * 4) as u64;
                } else {
                    pc += 4;
                }
                continue;
            }
            // TBZ / TBNZ
            if (ins & 0x7E00_0000) == 0x3600_0000 {
                let is_nz = ((ins >> 24) & 1) != 0;
                let bit = (((ins >> 31) & 1) << 5) | ((ins >> 19) & 0x1F);
                let rt = (ins & 0x1F) as usize;
                let mut imm = ((ins >> 5) & 0x3FFF) as i64;
                if (imm & 0x2000) != 0 {
                    imm -= 0x4000;
                }
                let bval = (cpu.get_x(rt) >> bit) & 1;
                if (bval != 0) == is_nz {
                    pc = (pc as i64 + imm * 4) as u64;
                } else {
                    pc += 4;
                }
                continue;
            }
            // ADR / ADRP
            if (ins & 0x1F00_0000) == 0x1000_0000 {
                let is_adrp = (ins >> 31) != 0;
                let rd = (ins & 0x1F) as usize;
                let immlo = ((ins >> 29) & 3) as i64;
                let immhi = ((ins >> 5) & 0x7FFFF) as i64;
                let mut imm = (immhi << 2) | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                let res = if is_adrp {
                    ((pc & !0xFFF) as i64 + (imm << 12)) as u64
                } else {
                    (pc as i64 + imm) as u64
                };
                cpu.set_x(rd, res);
                pc += 4;
                continue;
            }
            // Move wide immediate: MOVZ / MOVN / MOVK
            if (ins & 0x1F80_0000) == 0x1280_0000 {
                let sf = (ins >> 31) != 0;
                let opc = (ins >> 29) & 3;
                let hw = ((ins >> 21) & 3) * 16;
                let imm16 = ((ins >> 5) & 0xFFFF) as u64;
                let rd = (ins & 0x1F) as usize;
                let val = match opc {
                    0 => !(imm16 << hw), // MOVN
                    2 => imm16 << hw,    // MOVZ
                    3 => (cpu.get_x(rd) & !(0xFFFFu64 << hw)) | (imm16 << hw), // MOVK
                    _ => break,
                };
                if sf {
                    cpu.set_x(rd, val);
                } else {
                    cpu.set_w(rd, val as u32);
                }
                pc += 4;
                continue;
            }
            // Add/Sub immediate
            if (ins & 0x1F00_0000) == 0x1100_0000 {
                let sf = (ins >> 31) != 0;
                let is_sub = ((ins >> 30) & 1) != 0;
                let set_f = ((ins >> 29) & 1) != 0;
                let sh = ((ins >> 22) & 3) == 1;
                let imm12 = ((ins >> 10) & 0xFFF) as u64;
                let imm = if sh { imm12 << 12 } else { imm12 };
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                let lhs = cpu.get_x_or_sp(rn);
                if sf {
                    let res = if set_f {
                        if is_sub {
                            set_flags_add64(&mut cpu, lhs, !imm, 1)
                        } else {
                            set_flags_add64(&mut cpu, lhs, imm, 0)
                        }
                    } else if is_sub {
                        lhs.wrapping_sub(imm)
                    } else {
                        lhs.wrapping_add(imm)
                    };
                    if set_f {
                        cpu.set_x(rd, res);
                    } else {
                        cpu.set_x_or_sp(rd, res);
                    }
                } else {
                    let l32 = lhs as u32;
                    let r32 = imm as u32;
                    let res = if set_f {
                        if is_sub {
                            set_flags_add32(&mut cpu, l32, !r32, 1)
                        } else {
                            set_flags_add32(&mut cpu, l32, r32, 0)
                        }
                    } else if is_sub {
                        l32.wrapping_sub(r32)
                    } else {
                        l32.wrapping_add(r32)
                    };
                    if set_f {
                        cpu.set_w(rd, res);
                    } else if rd == 31 {
                        cpu.set_x_or_sp(31, res as u64);
                    } else {
                        cpu.set_w(rd, res);
                    }
                }
                pc += 4;
                continue;
            }
            // Logical immediate (AND / ORR / EOR / ANDS)
            if (ins & 0x1F80_0000) == 0x1200_0000 {
                let sf = (ins >> 31) != 0;
                let opc = (ins >> 29) & 3;
                let n = (ins >> 22) & 1;
                let immr = (ins >> 16) & 0x3F;
                let imms = (ins >> 10) & 0x3F;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                let mask = match decode_bitmask_imm(n, imms, immr, if sf { 64 } else { 32 }) {
                    Some(m) => m,
                    None => break,
                };
                let lhs = cpu.get_x(rn);
                let res = match opc {
                    0 => lhs & mask,
                    1 => lhs | mask,
                    2 => lhs ^ mask,
                    3 => {
                        let r = lhs & mask;
                        if sf {
                            cpu.nzcv = ((r >> 63) != 0, r == 0, false, false);
                        } else {
                            let r32 = r as u32;
                            cpu.nzcv = ((r32 >> 31) != 0, r32 == 0, false, false);
                        }
                        r
                    }
                    _ => break,
                };
                if opc == 3 {
                    if sf {
                        cpu.set_x(rd, res);
                    } else {
                        cpu.set_w(rd, res as u32);
                    }
                } else if sf {
                    cpu.set_x_or_sp(rd, res);
                } else {
                    cpu.set_w(rd, res as u32);
                }
                pc += 4;
                continue;
            }
            // Bitfield: SBFM / BFM / UBFM
            if (ins & 0x1F80_0000) == 0x1300_0000 {
                let sf = (ins >> 31) != 0;
                let opc = (ins >> 29) & 3;
                let immr = (ins >> 16) & 0x3F;
                let imms = (ins >> 10) & 0x3F;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                let bits = if sf { 64u32 } else { 32u32 };
                let src = if sf {
                    cpu.get_x(rn)
                } else {
                    cpu.get_x(rn) as u32 as u64
                };
                let res = if opc == 2 {
                    // UBFM
                    if imms >= immr {
                        let width = imms - immr + 1;
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        (src >> immr) & mask
                    } else {
                        let lshift = bits - immr;
                        let width = imms + 1;
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        (src & mask) << lshift
                    }
                } else if opc == 1 {
                    // BFM (BFI / BFXIL): inserts bitfield into existing destination register
                    let dst_prev = if sf {
                        cpu.get_x(rd)
                    } else {
                        cpu.get_x(rd) as u32 as u64
                    };
                    if imms >= immr {
                        // BFXIL Rd, Rn, #immr, #(imms - immr + 1)
                        let width = imms - immr + 1;
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        (dst_prev & !mask) | ((src >> immr) & mask)
                    } else {
                        // BFI Rd, Rn, #(bits - immr), #(imms + 1)
                        let lshift = bits - immr;
                        let width = imms + 1;
                        let low_mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        let dst_mask = low_mask.wrapping_shl(lshift);
                        (dst_prev & !dst_mask) | ((src & low_mask).wrapping_shl(lshift))
                    }
                } else if opc == 0 {
                    // SBFM
                    if imms >= immr {
                        let width = imms - immr + 1;
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        let mut v = (src >> immr) & mask;
                        if width < 64 && ((v >> (width - 1)) & 1) != 0 {
                            v |= !mask;
                        }
                        v
                    } else {
                        let lshift = bits - immr;
                        let width = imms + 1;
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        let mut v = (src & mask) << lshift;
                        let top = lshift + width;
                        if top < 64 && ((v >> (top - 1)) & 1) != 0 {
                            v |= !((1u64 << top) - 1);
                        }
                        v
                    }
                } else {
                    break;
                };
                if sf {
                    cpu.set_x(rd, res);
                } else {
                    cpu.set_w(rd, res as u32);
                }
                pc += 4;
                continue;
            }
            // Add/Sub shifted register & Logical shifted register
            if (ins & 0x1F00_0000) == 0x0B00_0000 || (ins & 0x1F00_0000) == 0x0A00_0000 {
                let is_arith = (ins & 0x1F00_0000) == 0x0B00_0000;
                let sf = (ins >> 31) != 0;
                let opc = (ins >> 29) & 3;
                let shift_type = (ins >> 22) & 3;
                let inv_rm = !is_arith && ((ins >> 21) & 1) != 0;
                let rm = ((ins >> 16) & 0x1F) as usize;
                let imm6 = (ins >> 10) & 0x3F;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;

                let lhs = cpu.get_x(rn);
                let raw_rm = cpu.get_x(rm);
                let shifted = if sf {
                    match shift_type {
                        0 => raw_rm.wrapping_shl(imm6),
                        1 => raw_rm.wrapping_shr(imm6),
                        2 => ((raw_rm as i64).wrapping_shr(imm6)) as u64,
                        _ => raw_rm.rotate_right(imm6),
                    }
                } else {
                    let r32 = raw_rm as u32;
                    (match shift_type {
                        0 => r32.wrapping_shl(imm6),
                        1 => r32.wrapping_shr(imm6),
                        2 => ((r32 as i32).wrapping_shr(imm6)) as u32,
                        _ => r32.rotate_right(imm6),
                    }) as u64
                };
                let rhs = if inv_rm { !shifted } else { shifted };

                if is_arith {
                    if sf {
                        let res = match opc {
                            0 => lhs.wrapping_add(rhs),
                            1 => set_flags_add64(&mut cpu, lhs, rhs, 0),
                            2 => lhs.wrapping_sub(rhs),
                            _ => set_flags_add64(&mut cpu, lhs, !rhs, 1),
                        };
                        cpu.set_x(rd, res);
                    } else {
                        let l32 = lhs as u32;
                        let r32 = rhs as u32;
                        let res = match opc {
                            0 => l32.wrapping_add(r32),
                            1 => set_flags_add32(&mut cpu, l32, r32, 0),
                            2 => l32.wrapping_sub(r32),
                            _ => set_flags_add32(&mut cpu, l32, !r32, 1),
                        };
                        cpu.set_w(rd, res);
                    }
                } else {
                    let res = match opc {
                        0 => lhs & rhs,
                        1 => lhs | rhs,
                        2 => lhs ^ rhs,
                        _ => {
                            let r = lhs & rhs;
                            if sf {
                                cpu.nzcv = ((r >> 63) != 0, r == 0, false, false);
                            } else {
                                let r32 = r as u32;
                                cpu.nzcv = ((r32 >> 31) != 0, r32 == 0, false, false);
                            }
                            r
                        }
                    };
                    if sf {
                        cpu.set_x(rd, res);
                    } else {
                        cpu.set_w(rd, res as u32);
                    }
                }
                pc += 4;
                continue;
            }
            // Data-processing 2-source (LSLV / LSRV / ASRV / RORV / UDIV / SDIV) & 3-source (MADD / MSUB)
            if (ins & 0x1FE0_0000) == 0x1AC0_0000 {
                let sf = (ins >> 31) != 0;
                let rm = ((ins >> 16) & 0x1F) as usize;
                let op2 = (ins >> 10) & 0x3F;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                let a = cpu.get_x(rn);
                let b = cpu.get_x(rm);
                if sf {
                    let res = match op2 {
                        2 => if b == 0 { 0 } else { a / b },
                        3 => if b == 0 { 0 } else { ((a as i64).wrapping_div(b as i64)) as u64 },
                        8 => a.wrapping_shl((b & 63) as u32),
                        9 => a.wrapping_shr((b & 63) as u32),
                        10 => ((a as i64).wrapping_shr((b & 63) as u32)) as u64,
                        11 => a.rotate_right((b & 63) as u32),
                        _ => break,
                    };
                    cpu.set_x(rd, res);
                } else {
                    let a32 = a as u32;
                    let b32 = b as u32;
                    let res = match op2 {
                        2 => if b32 == 0 { 0 } else { a32 / b32 },
                        3 => if b32 == 0 { 0 } else { ((a32 as i32).wrapping_div(b32 as i32)) as u32 },
                        8 => a32.wrapping_shl(b32 & 31),
                        9 => a32.wrapping_shr(b32 & 31),
                        10 => ((a32 as i32).wrapping_shr(b32 & 31)) as u32,
                        11 => a32.rotate_right(b32 & 31),
                        _ => break,
                    };
                    cpu.set_w(rd, res);
                }
                pc += 4;
                continue;
            }
            if (ins & 0x1F00_0000) == 0x1B00_0000 {
                // MADD / MSUB
                let sf = (ins >> 31) != 0;
                let rm = ((ins >> 16) & 0x1F) as usize;
                let o0 = ((ins >> 15) & 1) != 0;
                let ra = ((ins >> 10) & 0x1F) as usize;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                if sf {
                    let prod = cpu.get_x(rn).wrapping_mul(cpu.get_x(rm));
                    let res = if o0 {
                        cpu.get_x(ra).wrapping_sub(prod)
                    } else {
                        cpu.get_x(ra).wrapping_add(prod)
                    };
                    cpu.set_x(rd, res);
                } else {
                    let prod = (cpu.get_x(rn) as u32).wrapping_mul(cpu.get_x(rm) as u32);
                    let res = if o0 {
                        (cpu.get_x(ra) as u32).wrapping_sub(prod)
                    } else {
                        (cpu.get_x(ra) as u32).wrapping_add(prod)
                    };
                    cpu.set_w(rd, res);
                }
                pc += 4;
                continue;
            }
            // Conditional select: CSEL / CSINC / CSINV / CSNEG
            if (ins & 0x1FE0_0000) == 0x1A80_0000 {
                let sf = (ins >> 31) != 0;
                let op = ((ins >> 30) & 1) != 0;
                let rm = ((ins >> 16) & 0x1F) as usize;
                let cond = (ins >> 12) & 0xF;
                let o2 = ((ins >> 10) & 3) == 1;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rd = (ins & 0x1F) as usize;
                let val = if cpu.eval_cond(cond) {
                    cpu.get_x(rn)
                } else {
                    let mut v = cpu.get_x(rm);
                    if op {
                        v = !v;
                    }
                    if o2 {
                        v = v.wrapping_add(1);
                    }
                    v
                };
                if sf {
                    cpu.set_x(rd, val);
                } else {
                    cpu.set_w(rd, val as u32);
                }
                pc += 4;
                continue;
            }
            // Conditional compare: CCMN / CCMP (imm or reg)
            if (ins & 0x1FE0_0410) == 0x1A40_0000 {
                let sf = (ins >> 31) != 0;
                let is_sub = ((ins >> 30) & 1) != 0;
                let is_imm = ((ins >> 11) & 1) != 0;
                let rm_or_imm = ((ins >> 16) & 0x1F) as u64;
                let cond = (ins >> 12) & 0xF;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let nzcv_imm = ins & 0xF;
                if cpu.eval_cond(cond) {
                    let lhs = cpu.get_x(rn);
                    let rhs = if is_imm { rm_or_imm } else { cpu.get_x(rm_or_imm as usize) };
                    if sf {
                        if is_sub {
                            set_flags_add64(&mut cpu, lhs, !rhs, 1);
                        } else {
                            set_flags_add64(&mut cpu, lhs, rhs, 0);
                        }
                    } else if is_sub {
                        set_flags_add32(&mut cpu, lhs as u32, !(rhs as u32), 1);
                    } else {
                        set_flags_add32(&mut cpu, lhs as u32, rhs as u32, 0);
                    }
                } else {
                    cpu.nzcv = (
                        (nzcv_imm & 8) != 0,
                        (nzcv_imm & 4) != 0,
                        (nzcv_imm & 2) != 0,
                        (nzcv_imm & 1) != 0,
                    );
                }
                pc += 4;
                continue;
            }
            // Load/Store Pair (STP / LDP 32/64-bit signed offset, pre-index, post-index)
            if (ins & 0x3E00_0000) == 0x2800_0000 {
                let opc = (ins >> 30) & 3;
                let mode = (ins >> 23) & 3;
                let is_load = ((ins >> 22) & 1) != 0;
                let mut imm7 = ((ins >> 15) & 0x7F) as i64;
                if (imm7 & 0x40) != 0 {
                    imm7 -= 0x80;
                }
                let rt2 = ((ins >> 10) & 0x1F) as usize;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rt = (ins & 0x1F) as usize;
                let scale = if opc == 2 { 8i64 } else if opc == 0 { 4i64 } else { break };
                let off = imm7 * scale;
                let base = cpu.get_x_or_sp(rn);
                let addr = match mode {
                    1 => base,                        // post-index
                    2 => (base as i64 + off) as u64,  // signed offset
                    3 => (base as i64 + off) as u64,  // pre-index
                    _ => break,
                };
                let sz = scale as usize;
                if is_load {
                    let mut b1 = [0u8; 8];
                    let mut b2 = [0u8; 8];
                    if !cpu.read_sandbox(&vmem, addr, &mut b1[..sz])
                        || !cpu.read_sandbox(&vmem, addr + (sz as u64), &mut b2[..sz])
                    {
                        break;
                    }
                    let v1 = u64::from_le_bytes(b1);
                    let v2 = u64::from_le_bytes(b2);
                    if sz == 8 {
                        cpu.set_x(rt, v1);
                        cpu.set_x(rt2, v2);
                    } else {
                        cpu.set_w(rt, v1 as u32);
                        cpu.set_w(rt2, v2 as u32);
                    }
                } else {
                    let v1 = cpu.get_x(rt).to_le_bytes();
                    let v2 = cpu.get_x(rt2).to_le_bytes();
                    if !cpu.write_sandbox(&mut vmem, addr, &v1[..sz], &is_rw_va, &mut wrote_rw)
                        || !cpu.write_sandbox(
                            &mut vmem,
                            addr + (sz as u64),
                            &v2[..sz],
                            &is_rw_va,
                            &mut wrote_rw,
                        )
                    {
                        break;
                    }
                }
                if mode == 1 || mode == 3 {
                    cpu.set_x_or_sp(rn, (base as i64 + off) as u64);
                }
                pc += 4;
                continue;
            }
            // Load/Store Single Register (unsigned imm12, unscaled imm9, pre/post, reg offset)
            if (ins & 0x3B00_0000) == 0x3900_0000 || (ins & 0x3B20_0000) == 0x3800_0000 || (ins & 0x3B20_0800) == 0x3820_0800 {
                let size_code = (ins >> 30) & 3;
                let opc = (ins >> 22) & 3;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let rt = (ins & 0x1F) as usize;
                let sz = 1usize << size_code;
                let base = cpu.get_x_or_sp(rn);

                let (addr, wb_addr) = if (ins & 0x3B00_0000) == 0x3900_0000 {
                    let imm12 = ((ins >> 10) & 0xFFF) as u64;
                    (base.wrapping_add(imm12 * (sz as u64)), None)
                } else if (ins & 0x3B20_0800) == 0x3820_0800 {
                    // Register offset
                    let rm = ((ins >> 16) & 0x1F) as usize;
                    let opt = (ins >> 13) & 7;
                    let s_bit = ((ins >> 12) & 1) != 0;
                    let idx_raw = cpu.get_x(rm);
                    let idx_ext = match opt {
                        2 => idx_raw as u32 as u64,
                        3 => idx_raw,
                        6 => (idx_raw as i32 as i64) as u64,
                        7 => idx_raw,
                        _ => break,
                    };
                    let sh = if s_bit { size_code } else { 0 };
                    (base.wrapping_add(idx_ext.wrapping_shl(sh)), None)
                } else {
                    let mode = (ins >> 10) & 3;
                    let mut imm9 = ((ins >> 12) & 0x1FF) as i64;
                    if (imm9 & 0x100) != 0 {
                        imm9 -= 0x200;
                    }
                    let target = (base as i64 + imm9) as u64;
                    match mode {
                        0 => (target, None),         // unscaled LDUR/STUR
                        1 => (base, Some(target)),   // post-index
                        3 => (target, Some(target)), // pre-index
                        _ => break,
                    }
                };

                if opc == 0 {
                    // STORE
                    let val = cpu.get_x(rt).to_le_bytes();
                    if !cpu.write_sandbox(&mut vmem, addr, &val[..sz], &is_rw_va, &mut wrote_rw) {
                        break;
                    }
                } else {
                    // LOAD (zero or sign extended)
                    let mut b = [0u8; 8];
                    if !cpu.read_sandbox(&vmem, addr, &mut b[..sz]) {
                        break;
                    }
                    let raw_val = u64::from_le_bytes(b);

                    match opc {
                        1 => {
                            if sz == 8 {
                                cpu.set_x(rt, raw_val);
                            } else {
                                cpu.set_w(rt, raw_val as u32);
                            }
                        }
                        2 => {
                            // Sign-extend to 64-bit
                            let sext = match sz {
                                1 => (raw_val as u8 as i8 as i64) as u64,
                                2 => (raw_val as u16 as i16 as i64) as u64,
                                4 => (raw_val as u32 as i32 as i64) as u64,
                                _ => raw_val,
                            };
                            cpu.set_x(rt, sext);
                        }
                        3 => {
                            // Sign-extend to 32-bit
                            let sext32 = match sz {
                                1 => (raw_val as u8 as i8 as i32) as u32,
                                2 => (raw_val as u16 as i16 as i32) as u32,
                                _ => raw_val as u32,
                            };
                            cpu.set_w(rt, sext32);
                        }
                        _ => break,
                    }
                }
                if let Some(wb) = wb_addr {
                    cpu.set_x_or_sp(rn, wb);
                }
                pc += 4;
                continue;
            }

            // Basic SIMD zeroing (`MOVI Vd.2D, #0` = 0x4F00E400 / 0x0F00E400 / `EOR Vd.16B, Vd, Vd`)
            // and 128-bit zero stores (`STR Qd, [Xn, #off]` = 0x3DC00000, `STP Qa, Qb, [Xn, #off]` = 0xACC00000)
            if (ins & 0xBFF8_9C00) == 0x0F00_0400 || (ins & 0xFFE0_FC00) == 0x6E20_1C00 {
                pc += 4;
                continue;
            }
            if (ins & 0xFFC0_0000) == 0x3D80_0000 {
                // STR Qd, [Xn, #imm12*16] (used for zero-initializing local stack arrays)
                let imm12 = ((ins >> 10) & 0xFFF) as u64;
                let rn = ((ins >> 5) & 0x1F) as usize;
                let addr = cpu.get_x_or_sp(rn).wrapping_add(imm12 * 16);
                if addr >= STACK_BASE && addr + 16 <= STACK_BASE + STACK_SIZE as u64 {
                    let so = (addr - STACK_BASE) as usize;
                    cpu.stack[so..so + 16].fill(0);
                    pc += 4;
                    continue;
                }
            }
            if (ins & 0xFE40_0000) == 0xAC00_0000 {
                // STP Qa, Qb, [Xn, #imm7*16]
                let mut imm7 = ((ins >> 15) & 0x7F) as i64;
                if (imm7 & 0x40) != 0 {
                    imm7 -= 0x80;
                }
                let rn = ((ins >> 5) & 0x1F) as usize;
                let addr = (cpu.get_x_or_sp(rn) as i64 + imm7 * 16) as u64;
                if addr >= STACK_BASE && addr + 32 <= STACK_BASE + STACK_SIZE as u64 {
                    let so = (addr - STACK_BASE) as usize;
                    cpu.stack[so..so + 32].fill(0);
                    pc += 4;
                    continue;
                }
            }

            // Unsupported instruction (FP/SIMD/atomic/SVC) -> stop safely
            break;
        }

        if ok_finish && (wrote_rw || used_heap) {
            executed_decoders += 1;
            if used_heap {
                // Harvest C++ `std::string` plaintext buffers allocated inside sandbox heap!
                let heap_slice = &cpu.heap[0x100..cpu.heap_cursor];
                let mut hi = 0usize;
                while hi < heap_slice.len() {
                    if (0x20..0x7F).contains(&heap_slice[hi]) {
                        let hs = hi;
                        while hi < heap_slice.len()
                            && ((0x20..0x7F).contains(&heap_slice[hi])
                                || heap_slice[hi] == b'\n'
                                || heap_slice[hi] == b'\t')
                        {
                            hi += 1;
                        }
                        if hi - hs >= 3 {
                            let cand = &heap_slice[hs..hi];
                            if cand.len() <= 64 {
                                candidate_key_blobs.push(cand.to_vec());
                            }
                            let txt = String::from_utf8_lossy(cand).into_owned();
                            if !harvested_heap_strings.iter().any(|e| e.text == txt) {
                                harvested_heap_strings.push(DecryptedStringEntry {
                                    va: start_va,
                                    text: txt,
                                });
                            }
                        }
                    } else {
                        hi += 1;
                    }
                }
            }
        } else {
            vmem = snapshot;
        }
    }

    if executed_decoders == 0 {
        return None;
    }

    // Write modified RW bytes (excluding pure relocation pointers!) back into output ELF file
    let mut out = raw.to_vec();
    let mut modified_bytes_count = 0usize;
    let mut recovered_strings = harvested_heap_strings;

    for &(po, pv, pfs, _, pfl) in &loads {
        if (pfl & 2) == 0 || (pfl & 1) != 0 {
            continue;
        }
        let va_s = pv as usize;
        let len = (pfs as usize).min(vmem.len().saturating_sub(va_s));
        let mut i = 0usize;
        while i < len {
            if vmem[va_s + i] != vmem_before[va_s + i] {
                // Found a decrypted region! Copy modified bytes to output file
                let reg_start = i;
                while i < len && (vmem[va_s + i] != vmem_before[va_s + i] || vmem[va_s + i] != 0) {
                    let foff = (po as usize) + i;
                    if foff < out.len() && vmem[va_s + i] != vmem_before[va_s + i] {
                        out[foff] = vmem[va_s + i];
                        modified_bytes_count += 1;
                    }
                    if vmem[va_s + i] == 0 {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let slice = &vmem[va_s + reg_start..va_s + i];
                let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                let candidate = &slice[..nul];
                if !candidate.is_empty() && candidate.len() <= 64 {
                    candidate_key_blobs.push(candidate.to_vec());
                }
                if candidate.len() >= 3
                    && candidate
                        .iter()
                        .all(|&b| (0x20..0x7F).contains(&b) || b == b'\n' || b == b'\t')
                {
                    recovered_strings.push(DecryptedStringEntry {
                        va: pv + (reg_start as u64),
                        text: String::from_utf8_lossy(candidate).into_owned(),
                    });
                }
            } else {
                i += 1;
            }
        }
    }

    if modified_bytes_count == 0 && recovered_strings.is_empty() {
        return None;
    }

    Some(OllvmStringDecryptReport {
        patched_elf: out,
        executed_decoders,
        modified_bytes_count,
        recovered_strings,
        candidate_key_blobs,
    })
}
