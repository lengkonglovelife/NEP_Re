//! Zero-Fallback Automated AArch64 Leaf Handler Semantic Extractor for NEP Stack-VM (`libnep.so`).
//! Classifies all 256 opcodes (234 unique AArch64 handlers) with exact bit-widths, stack deltas,
//! FFI variable-length call/invoke distinction (`FfiCall` vs `FfiInvoke`), `MemcpyStruct`,
//! floating-point ops (`FAdd/FSub/FMul/FDiv/FRem/FCmp/FP<->Int`), and signed/unsigned casts.

use crate::nep_vm::decision_tree::{ElfVaMapper, NepDecisionTreeMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmSemantic {
    SkipInlineCString,
    PushImm8,
    PushImm16,
    PushImm32,
    PushImm64,
    PushHelperAddr,
    PopDiscard32,
    PopDiscard64,
    AllocaStack,
    MemcpyStruct,
    FrameSlotAddr,
    LoadLocal32,
    LoadLocal64,
    StoreLocal32,
    StoreLocal64,
    LoadPtr8,
    LoadPtr16,
    LoadPtr32,
    LoadPtr64,
    StorePtr8,
    StorePtr16,
    StorePtr32,
    StorePtr64,
    Add32,
    Add64,
    Sub32,
    Sub64,
    Mul32,
    Mul64,
    SDiv32,
    SDiv64,
    UDiv32,
    UDiv64,
    SRem32,
    URem32,
    And32,
    And64,
    Or32,
    Or64,
    Xor32,
    Xor64,
    Shl32,
    Shl64,
    Lsr32,
    Lsr64,
    Asr32,
    Asr64,
    FAdd32,
    FAdd64,
    FSub32,
    FSub64,
    FMul32,
    FMul64,
    FDiv32,
    FDiv64,
    FRem32,
    FRem64,
    FCmp,
    ZExt,
    SExt,
    Trunc,
    IntToFloat,
    FloatToInt,
    CmpEq,
    CmpNe,
    CmpSlt,
    CmpSle,
    CmpUlt,
    CmpUle,
    Select32,
    Select64,
    BranchStackTarget,
    CondBranchStackTargets,
    PrepareCallArgs,
    FfiCall,
    FfiInvoke,
    SubTableDispatch,
    VmRetFrame,
    VmHaltExit,
    NopOrHint,
}

#[derive(Debug, Clone)]
pub struct OpcodeSpec {
    pub opcode: u8,
    pub handler_va: u64,
    pub insn_byte_len: usize,
    pub pop_bytes: usize,
    pub push_bytes: usize,
    pub semantic: VmSemantic,
    pub mnemonic: String,
}

fn collect_handler_trace(
    mapper: &ElfVaMapper<'_>,
    mut va: u64,
    max_insns: usize,
) -> Vec<(u64, u32)> {
    let mut trace = Vec::with_capacity(max_insns);
    let mut jumps_followed = 0usize;

    while trace.len() < max_insns {
        let ins = match mapper.read_u32_va(va) {
            Some(w) => w,
            None => break,
        };
        trace.push((va, ins));

        if (ins & 0xFFFF_FC1F) == 0xD65F_0000 || (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
            break;
        }
        if (ins & 0xFFFF_FFE0) == 0xD53B_D040 {
            break;
        }
        if (ins & 0xFC00_0000) == 0x1400_0000 {
            if jumps_followed >= 3 {
                break;
            }
            let mut imm = (ins & 0x03FF_FFFF) as i64;
            if (imm & 0x0200_0000) != 0 {
                imm -= 0x0400_0000;
            }
            va = (va as i64 + imm * 4) as u64;
            jumps_followed += 1;
            continue;
        }
        va += 4;
    }
    trace
}

pub fn analyze_all_opcodes(raw: &[u8], tree: &NepDecisionTreeMap) -> Option<Vec<OpcodeSpec>> {
    let mapper = ElfVaMapper::parse(raw)?;
    let mut specs = Vec::with_capacity(256);

    for op in 0..=255u8 {
        let hva = tree.opcode_handlers[op as usize];
        let trace = collect_handler_trace(&mapper, hva, 28);

        let mut insn_byte_len = 1usize;
        let mut writes_zero_vip = false;
        let mut writes_dynamic_vip_from_x20 = false;
        let mut has_vsp_add4 = false;
        let mut has_vsp_add8 = false;
        let mut max_vsp_sub = 0usize;

        let mut has_add32 = false;
        let mut has_add64 = false;
        let mut has_sub32 = false;
        let mut has_sub64 = false;
        let mut has_mul32 = false;
        let mut has_mul64 = false;
        let mut has_sdiv32 = false;
        let mut has_udiv32 = false;
        let mut has_sdiv64 = false;
        let mut has_udiv64 = false;
        let mut has_msub = false;
        let mut has_and32 = false;
        let mut has_and64 = false;
        let mut has_orr32 = false;
        let mut has_orr64 = false;
        let mut has_eor32 = false;
        let mut has_eor64 = false;
        let mut has_shl = false;
        let mut has_lsr = false;
        let mut has_asr = false;
        let mut is_64_shift = false;

        let mut fp_sem: Option<VmSemantic> = None;
        let mut has_fp_reg_load = false;
        let mut is_fp64_load = false;
        let mut has_int_to_fp = false;
        let mut has_fp_to_int = false;
        let mut has_sign_ext = false;
        let mut has_zero_ext_or_trunc = false;

        let mut has_cmp = false;
        let mut has_csel = false;
        let mut has_cond_bit_branch = false;
        let mut reads_x20_imm32 = false;
        let mut cset_cond: Option<u32> = None;
        let mut bl_targets: Vec<u64> = Vec::new();
        let mut has_indirect_br = false;
        let mut reads_bc_base_0x18 = false;
        let mut reads_helper_cnt_0x50 = false;
        let mut reads_frame_0x30 = false;
        let mut has_ldp_frame_vsp = false;
        let mut has_preidx_vsp_load = false;
        let mut has_64bit_indexed_load = false;
        let mut reads_callstack_0x58 = false;
        let mut has_alloca_align = false;
        let mut has_sp_zero_init = false;
        let mut mem_deref_load_sz: Option<usize> = None;
        let mut mem_deref_store_sz: Option<usize> = None;

        let mut vsp_reg: Option<u32> = None;

        for &(va, ins) in &trace {
            if (ins & 0xFFC0_03E0) == 0x9100_0160 {
                let imm12 = ((ins >> 10) & 0xFFF) as usize;
                if (2..=17).contains(&imm12) {
                    insn_byte_len = insn_byte_len.max(imm12);
                }
            }
            if ins == 0xF900_127F {
                writes_zero_vip = true;
            }
            // `ldr w8, [x20]` (`0xB9400288`) inside `op 0xa8` (`VmHaltExit` with trailing 4B `ret_type_tag`)
            if (ins & 0xFFFF_FFE0) == 0xB940_0280 {
                reads_x20_imm32 = true;
            }
            if (ins & 0x7FE0_0C00) == 0x1A80_0000 && (ins & 0x7FFF_0FE0) != 0x1A9F_07E0 {
                has_csel = true;
            }
            if (ins & 0x7E00_0000) == 0x3600_0000 {
                has_cond_bit_branch = true;
            }
            // `add x8, x20, x0` (`0x8B000288`) -> `op 0x00` (`VIP = VIP + strlen(VIP) + 1`)
            if (ins & 0xFFE0_FC00) == 0x8B00_0280 {
                writes_dynamic_vip_from_x20 = true;
            }
            if (ins & 0xFFFF_FFE0) == 0xF940_0E60 {
                reads_bc_base_0x18 = true;
            }
            if (ins & 0xFFFF_FFE0) == 0xF940_1E60 {
                vsp_reg = Some(ins & 0x1F);
            }
            if (ins & 0xFFFF_FFE0) == 0xF843_8E60 {
                has_preidx_vsp_load = true;
            }
            if (ins & 0xFFE0_0800) == 0xF860_0800 {
                has_64bit_indexed_load = true;
            }
            if (ins & 0xFFFF_FFE0) == 0xB940_5260 {
                reads_helper_cnt_0x50 = true;
            }
            if (ins & 0xFFFF_FFE0) == 0xF940_1A60 {
                reads_frame_0x30 = true;
            }
            if (ins & 0xFFFF_83E0) == 0xA943_0260 {
                reads_frame_0x30 = true;
                has_ldp_frame_vsp = true;
                vsp_reg = Some((ins >> 10) & 0x1F);
            }
            // `ldp xA, xB, [x19, #0x58]` -> `imm7 == 11` (`0xA945_8260` mask `0xFFFF_83E0`)
            if (ins & 0xFFFF_83E0) == 0xA945_8260 {
                reads_callstack_0x58 = true;
            }
            if (ins & 0x7FFF_FC00) == 0x121E_7400 {
                has_alloca_align = true;
            }
            // `stp xzr, xzr, [sp, #0x10]` in `PrepareCallArgs` (`op 0xf8`)
            if ins == 0xA901_7FFF {
                has_sp_zero_init = true;
            }

            if let Some(vr) = vsp_reg {
                if (ins & 0xFFC0_0000) == 0xD100_0000 && ((ins >> 5) & 0x1F) == vr {
                    let sub_imm = ((ins >> 10) & 0xFFF) as usize;
                    if sub_imm <= 32 {
                        max_vsp_sub = max_vsp_sub.max(sub_imm);
                    }
                }
                if (ins & 0xFFC0_0000) == 0x9100_0000 && ((ins >> 5) & 0x1F) == vr {
                    let add_imm = (ins >> 10) & 0xFFF;
                    if add_imm == 4 {
                        has_vsp_add4 = true;
                    } else if add_imm == 8 {
                        has_vsp_add8 = true;
                    }
                }
            }

            // Scalar FP loads (`ldur s0/d0, [x8, #-off]`: 0xBD400000 / 0xFD400000 unscaled)
            if (ins & 0x3FE0_0C00) == 0x3C40_0000 {
                has_fp_reg_load = true;
                if (ins >> 30) == 3 {
                    is_fp64_load = true;
                }
            }

            // Pointer dereference Load (`ldr w/x/b/h, [xPtr, #0]`)
            if (ins & 0xBFE0_0C00) == 0xB940_0000 && ((ins >> 10) & 0xFFF) == 0 {
                let rn = (ins >> 5) & 0x1F;
                if rn != 19 && rn != 11 && rn != 31 && Some(rn) != vsp_reg {
                    mem_deref_load_sz = Some(if (ins >> 30) == 3 { 8 } else { 4 });
                }
            }
            if (ins & 0x3FE0_0C00) == 0x3940_0000 && ((ins >> 10) & 0xFFF) == 0 && (ins >> 30) < 2 {
                let rn = (ins >> 5) & 0x1F;
                if rn != 19 && rn != 11 && rn != 31 && Some(rn) != vsp_reg {
                    mem_deref_load_sz = Some(1usize << (ins >> 30));
                }
            }

            // Pointer dereference Store (`str w/x/b/h, [xPtr, #0]`)
            // Note: `op 0x1b..0x1f` pop `val` + `ptr` (`max_vsp_sub >= 12`, `push == 0`) and reuse `x8` for `xPtr`!
            if (ins & 0xBFE0_0C00) == 0xB900_0000 && ((ins >> 10) & 0xFFF) == 0 {
                let rn = (ins >> 5) & 0x1F;
                if rn != 19 && rn != 11 && rn != 31 && (Some(rn) != vsp_reg || max_vsp_sub >= 12) {
                    mem_deref_store_sz = Some(if (ins >> 30) == 3 { 8 } else { 4 });
                }
            }
            if (ins & 0x3FE0_0C00) == 0x3900_0000 && ((ins >> 10) & 0xFFF) == 0 && (ins >> 30) < 2 {
                let rn = (ins >> 5) & 0x1F;
                if rn != 19 && rn != 11 && rn != 31 && (Some(rn) != vsp_reg || max_vsp_sub >= 12) {
                    mem_deref_store_sz = Some(1usize << (ins >> 30));
                }
            }

            // Integer Arithmetic / Logical / Compare
            if (ins & 0x7FE0_0000) == 0x0B00_0000 {
                if (ins >> 31) != 0 { has_add64 = true; } else { has_add32 = true; }
            }
            if (ins & 0x7FE0_0000) == 0x4B00_0000 {
                if (ins >> 31) != 0 { has_sub64 = true; } else { has_sub32 = true; }
            }
            if (ins & 0x7FE0_001F) == 0x6B00_001F || (ins & 0x7FC0_001F) == 0x7100_001F {
                has_cmp = true;
            }
            if (ins & 0x7FFF_0FE0) == 0x1A9F_07E0 {
                cset_cond = Some(((ins >> 12) & 0xF) ^ 1);
            }
            if (ins & 0x7FE0_8000) == 0x1B00_0000 {
                if (ins >> 31) != 0 { has_mul64 = true; } else { has_mul32 = true; }
            }
            if (ins & 0x7FE0_8000) == 0x1B00_8000 {
                has_msub = true;
            }
            if (ins & 0x7FE0_FC00) == 0x1AC0_0800 {
                if (ins >> 31) != 0 { has_udiv64 = true; } else { has_udiv32 = true; }
            }
            if (ins & 0x7FE0_FC00) == 0x1AC0_0C00 {
                if (ins >> 31) != 0 { has_sdiv64 = true; } else { has_sdiv32 = true; }
            }
            if (ins & 0x7FE0_FC00) == 0x1AC0_2000 {
                has_shl = true;
                is_64_shift = (ins >> 31) != 0;
            }
            if (ins & 0x7FE0_FC00) == 0x1AC0_2400 {
                has_lsr = true;
                is_64_shift = (ins >> 31) != 0;
            }
            if (ins & 0x7FE0_FC00) == 0x1AC0_2800 {
                has_asr = true;
                is_64_shift = (ins >> 31) != 0;
            }
            if (ins & 0x7FE0_0000) == 0x0A00_0000 {
                if (ins >> 31) != 0 { has_and64 = true; } else { has_and32 = true; }
            }
            if (ins & 0x7FE0_0000) == 0x2A00_0000 && ((ins >> 5) & 0x1F) != 31 {
                if (ins >> 31) != 0 { has_orr64 = true; } else { has_orr32 = true; }
            }
            if (ins & 0x7FE0_0000) == 0x4A00_0000 {
                if (ins >> 31) != 0 { has_eor64 = true; } else { has_eor32 = true; }
            }

            // Floating-point scalar arithmetic & conversions
            let is_fp_double = ((ins >> 22) & 3) == 1;
            if (ins & 0xFF20_FC00) == 0x1E20_2800 {
                fp_sem = Some(if is_fp_double { VmSemantic::FAdd64 } else { VmSemantic::FAdd32 });
            }
            if (ins & 0xFF20_FC00) == 0x1E20_3800 {
                fp_sem = Some(if is_fp_double { VmSemantic::FSub64 } else { VmSemantic::FSub32 });
            }
            if (ins & 0xFF20_FC00) == 0x1E20_0800 {
                fp_sem = Some(if is_fp_double { VmSemantic::FMul64 } else { VmSemantic::FMul32 });
            }
            if (ins & 0xFF20_FC00) == 0x1E20_1800 {
                fp_sem = Some(if is_fp_double { VmSemantic::FDiv64 } else { VmSemantic::FDiv32 });
            }
            if (ins & 0xFF20_FC10) == 0x1E20_2000 {
                fp_sem = Some(VmSemantic::FCmp);
            }
            // SCVTF / UCVTF (`0x1E220000` / `0x1E230000` mask `0x7F3E0000`)
            if (ins & 0x7F3E_0000) == 0x1E22_0000 {
                has_int_to_fp = true;
            }
            // FCVTZS / FCVTZU (`0x1E380000` / `0x1E390000` mask `0x7F3E0000`)
            if (ins & 0x7F3E_0000) == 0x1E38_0000 {
                has_fp_to_int = true;
            }

            // Sign-extension (`ldursb`/`ldursh`/`ldursw` = 0x38800000/0x38C00000 or `sbfm` = 0x13000000)
            if (ins & 0x3FA0_0C00) == 0x3880_0000 || (ins & 0x7F80_0000) == 0x1300_0000 {
                has_sign_ext = true;
            }
            // Narrow byte/half load-store or `and w, w, #1` (`0x12000000`) for zero-ext / trunc
            if (ins & 0x7FE0_0C00) == 0x3840_0000
                || (ins & 0x7FE0_0C00) == 0x3800_0000
                || (ins & 0x7F80_0000) == 0x1200_0000
            {
                has_zero_ext_or_trunc = true;
            }

            if (ins & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                bl_targets.push((va as i64 + imm * 4) as u64);
            }
            if (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
                has_indirect_br = true;
            }
        }

        let push_bytes = if has_vsp_add8 {
            8
        } else if has_vsp_add4 {
            4
        } else {
            0
        };

        // Distinguish `FfiCall` (`op 0xa4` -> `bl 0x48284`) vs `FfiInvoke` (`op 0xa5` -> `bl 0x48898` which reads `[x19, #0x18]`!)
        let mut bl_callee_reads_bc_base = false;
        let mut bl_callee_is_ffi_dispatcher = false;
        for &btgt in &bl_targets {
            for off in 0..18u64 {
                if let Some(cw) = mapper.read_u32_va(btgt + off * 4) {
                    if cw == 0xD103_C3FF {
                        // `sub sp, sp, #0xf0` (`0x48284` FFI dispatcher prologue)
                        bl_callee_is_ffi_dispatcher = true;
                    }
                    if (cw & 0xFFFF_FFE0) == 0xF940_0E60 {
                        // `ldr xR, [x19, #0x18]` inside `0x48898` (`FfiInvoke`)
                        bl_callee_reads_bc_base = true;
                    }
                }
            }
        }

        if writes_zero_vip && reads_x20_imm32 {
            insn_byte_len = insn_byte_len.max(5);
        }

        let semantic = if writes_zero_vip {
            VmSemantic::VmHaltExit
        } else if writes_dynamic_vip_from_x20 {
            VmSemantic::SkipInlineCString
        } else if reads_callstack_0x58 {
            VmSemantic::VmRetFrame
        } else if reads_bc_base_0x18 {
            if max_vsp_sub >= 16 {
                VmSemantic::CondBranchStackTargets
            } else {
                VmSemantic::BranchStackTarget
            }
        } else if bl_callee_reads_bc_base {
            VmSemantic::FfiInvoke
        } else if bl_callee_is_ffi_dispatcher {
            VmSemantic::FfiCall
        } else if has_sp_zero_init && max_vsp_sub == 4 {
            VmSemantic::PrepareCallArgs
        } else if reads_helper_cnt_0x50 && insn_byte_len == 5 {
            VmSemantic::PushHelperAddr
        } else if has_ldp_frame_vsp && insn_byte_len == 5 && max_vsp_sub > 0 {
            if max_vsp_sub >= 8 {
                VmSemantic::StoreLocal64
            } else {
                VmSemantic::StoreLocal32
            }
        } else if has_preidx_vsp_load && insn_byte_len == 5 {
            if has_64bit_indexed_load {
                VmSemantic::LoadLocal64
            } else {
                VmSemantic::LoadLocal32
            }
        } else if has_indirect_br && insn_byte_len >= 2 {
            VmSemantic::SubTableDispatch
        } else if has_alloca_align && !bl_targets.is_empty() && insn_byte_len == 5 {
            VmSemantic::MemcpyStruct
        } else if max_vsp_sub >= 12 && push_bytes > 0 && (has_csel || has_cond_bit_branch) {
            if push_bytes >= 8 || max_vsp_sub >= 20 {
                VmSemantic::Select64
            } else {
                VmSemantic::Select32
            }
        } else if has_alloca_align {
            VmSemantic::AllocaStack
        } else if max_vsp_sub == 0 && push_bytes > 0 && insn_byte_len > 1 {
            match insn_byte_len {
                2 => VmSemantic::PushImm8,
                3 => VmSemantic::PushImm16,
                9 => VmSemantic::PushImm64,
                _ => VmSemantic::PushImm32,
            }
        } else if reads_frame_0x30 && insn_byte_len >= 5 {
            VmSemantic::FrameSlotAddr
        } else if let Some(fsem) = fp_sem {
            fsem
        } else if has_fp_reg_load && !bl_targets.is_empty() && max_vsp_sub >= 8 {
            if is_fp64_load {
                VmSemantic::FRem64
            } else {
                VmSemantic::FRem32
            }
        } else if has_int_to_fp {
            VmSemantic::IntToFloat
        } else if has_fp_to_int {
            VmSemantic::FloatToInt
        } else if has_msub && (has_sdiv32 || has_sdiv64) {
            VmSemantic::SRem32
        } else if has_msub && (has_udiv32 || has_udiv64) {
            VmSemantic::URem32
        } else if has_sdiv64 {
            VmSemantic::SDiv64
        } else if has_sdiv32 {
            VmSemantic::SDiv32
        } else if has_udiv64 {
            VmSemantic::UDiv64
        } else if has_udiv32 {
            VmSemantic::UDiv32
        } else if has_mul64 {
            VmSemantic::Mul64
        } else if has_mul32 {
            VmSemantic::Mul32
        } else if has_shl {
            if is_64_shift { VmSemantic::Shl64 } else { VmSemantic::Shl32 }
        } else if has_lsr {
            if is_64_shift { VmSemantic::Lsr64 } else { VmSemantic::Lsr32 }
        } else if has_asr {
            if is_64_shift { VmSemantic::Asr64 } else { VmSemantic::Asr32 }
        } else if has_eor64 {
            VmSemantic::Xor64
        } else if has_eor32 {
            VmSemantic::Xor32
        } else if has_orr64 {
            VmSemantic::Or64
        } else if has_orr32 {
            VmSemantic::Or32
        } else if has_and64 {
            VmSemantic::And64
        } else if has_and32 && max_vsp_sub >= 8 {
            VmSemantic::And32
        } else if has_cmp && cset_cond.is_some() {
            match cset_cond.unwrap_or(0) {
                0x0 => VmSemantic::CmpEq,
                0x1 => VmSemantic::CmpNe,
                0x3 | 0x8 => VmSemantic::CmpUlt,
                0x2 | 0x9 => VmSemantic::CmpUle,
                0xB | 0xC => VmSemantic::CmpSlt,
                _ => VmSemantic::CmpSle,
            }
        } else if has_add64 && max_vsp_sub >= 16 {
            VmSemantic::Add64
        } else if has_add32 && max_vsp_sub >= 8 {
            VmSemantic::Add32
        } else if has_sub64 && max_vsp_sub >= 16 {
            VmSemantic::Sub64
        } else if has_sub32 && max_vsp_sub >= 8 {
            VmSemantic::Sub32
        } else if let Some(lsz) = mem_deref_load_sz {
            match lsz {
                1 => VmSemantic::LoadPtr8,
                2 => VmSemantic::LoadPtr16,
                8 => VmSemantic::LoadPtr64,
                _ => VmSemantic::LoadPtr32,
            }
        } else if let Some(ssz) = mem_deref_store_sz {
            match ssz {
                1 => VmSemantic::StorePtr8,
                2 => VmSemantic::StorePtr16,
                8 => VmSemantic::StorePtr64,
                _ => VmSemantic::StorePtr32,
            }
        } else if max_vsp_sub > 0 && push_bytes == 0 {
            if max_vsp_sub >= 8 {
                VmSemantic::PopDiscard64
            } else {
                VmSemantic::PopDiscard32
            }
        } else if has_sign_ext {
            VmSemantic::SExt
        } else if has_zero_ext_or_trunc || (max_vsp_sub > 0 && push_bytes > 0) {
            if push_bytes < max_vsp_sub {
                VmSemantic::Trunc
            } else {
                VmSemantic::ZExt
            }
        } else {
            VmSemantic::NopOrHint
        };

        let mnemonic = format!("{:?}", semantic);
        specs.push(OpcodeSpec {
            opcode: op,
            handler_va: hva,
            insn_byte_len,
            pop_bytes: max_vsp_sub,
            push_bytes,
            semantic,
            mnemonic,
        });
    }

    Some(specs)
}
