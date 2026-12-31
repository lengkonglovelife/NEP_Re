//! Complete Register-Based `NEP-IR` Type System for De-virtualization & Native ARM64 Lowering.
//! Supports scalar integers (`I1..I64`), IEEE-754 floats (`F32`, `F64`), pointers (`Ptr`),
//! signed/unsigned/float casts (`IrCastKind`), direct/indirect native calls (`CallCallee`),
//! and de-obfuscated PLT / internal virtual address symbol bindings (`ExternalSymTarget`).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IrReg(pub u32);

impl fmt::Display for IrReg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "%r{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrWidth {
    Void,
    I1,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    Ptr,
}

impl IrWidth {
    #[inline]
    pub fn is_64(self) -> bool {
        matches!(self, IrWidth::I64 | IrWidth::F64 | IrWidth::Ptr)
    }

    #[inline]
    pub fn is_float(self) -> bool {
        matches!(self, IrWidth::F32 | IrWidth::F64)
    }

    pub fn c_type(self) -> &'static str {
        match self {
            IrWidth::Void => "void",
            IrWidth::I1 => "bool",
            IrWidth::I8 => "uint8_t",
            IrWidth::I16 => "uint16_t",
            IrWidth::I32 => "uint32_t",
            IrWidth::I64 => "uint64_t",
            IrWidth::F32 => "float",
            IrWidth::F64 => "double",
            IrWidth::Ptr => "uintptr_t",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrVal {
    Reg(IrReg),
    Imm(i64),
    FrameAddr(i32),
}

impl fmt::Display for IrVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IrVal::Reg(r) => write!(f, "{}", r),
            IrVal::Imm(v) => {
                if (-1024..=1024).contains(v) {
                    write!(f, "{}", v)
                } else {
                    write!(f, "0x{:x}", *v as u64)
                }
            }
            IrVal::FrameAddr(off) => write!(f, "&frame[0x{:x}]", off),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrBinOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    Lsr,
    Asr,
    FAdd,
    FSub,
    FMul,
    FDiv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrCmpOp {
    Eq,
    Ne,
    Slt,
    Sle,
    Ult,
    Ule,
    FEq,
    FLt,
    FLe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrCastKind {
    ZExt,
    SExt,
    Trunc,
    IntToFloat,
    FloatToInt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSymTarget {
    PltImport { name: String, plt_va: u64 },
    InternalVa { name: String, va: u64 },
    Unresolved { name: String, helper_index: u32 },
}

impl ExternalSymTarget {
    pub fn symbol_name(&self) -> &str {
        match self {
            ExternalSymTarget::PltImport { name, .. }
            | ExternalSymTarget::InternalVa { name, .. }
            | ExternalSymTarget::Unresolved { name, .. } => name,
        }
    }

    pub fn target_va(&self) -> Option<u64> {
        match self {
            ExternalSymTarget::PltImport { plt_va, .. } if *plt_va > 0 => Some(*plt_va),
            ExternalSymTarget::InternalVa { va, .. } if *va > 0 => Some(*va),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallCallee {
    Direct(ExternalSymTarget),
    Indirect(IrVal),
}

#[derive(Debug, Clone)]
pub enum IrInst {
    Assign {
        dst: IrReg,
        width: IrWidth,
        val: IrVal,
    },
    GlobalAddr {
        dst: IrReg,
        target: ExternalSymTarget,
    },
    Alloca {
        dst: IrReg,
        byte_size: u32,
        frame_offset: i32,
    },
    BinOp {
        op: IrBinOp,
        width: IrWidth,
        dst: IrReg,
        lhs: IrVal,
        rhs: IrVal,
    },
    Cast {
        kind: IrCastKind,
        dst: IrReg,
        from_width: IrWidth,
        to_width: IrWidth,
        src: IrVal,
    },
    Load {
        dst: IrReg,
        width: IrWidth,
        addr: IrVal,
    },
    Store {
        width: IrWidth,
        addr: IrVal,
        val: IrVal,
    },
    Cmp {
        op: IrCmpOp,
        width: IrWidth,
        dst: IrReg,
        lhs: IrVal,
        rhs: IrVal,
    },
    Select {
        dst: IrReg,
        width: IrWidth,
        cond: IrVal,
        true_val: IrVal,
        false_val: IrVal,
    },
    CallNative {
        dst: Option<IrReg>,
        ret_width: IrWidth,
        callee: CallCallee,
        args: Vec<(IrVal, IrWidth)>,
    },
    Jump {
        target_label: String,
    },
    CondJump {
        cond: IrVal,
        true_label: String,
        false_label: String,
    },
    Ret {
        val: Option<IrVal>,
        width: IrWidth,
    },
}

#[derive(Debug, Clone)]
pub struct IrBlock {
    pub id: usize,
    pub label: String,
    pub bc_offset: usize,
    pub insts: Vec<IrInst>,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub name: String,
    pub origin_va: u64,
    pub arg_count: usize,
    pub frame_bytes: u32,
    pub blocks: Vec<IrBlock>,
}

#[derive(Debug, Clone)]
pub struct IrModule {
    pub module_name: String,
    pub functions: Vec<IrFunction>,
}

impl IrModule {
    pub fn format_ir_text(&self) -> String {
        let mut s = format!("; NEP-IR v1.0 Module: {}\n\n", self.module_name);
        for func in &self.functions {
            s.push_str(&format!(
                "define @{} (origin_va=0x{:x}, args={}, frame={}B) {{\n",
                func.name, func.origin_va, func.arg_count, func.frame_bytes
            ));
            for blk in &func.blocks {
                s.push_str(&format!(
                    "{}:\t\t; bb#{} bc_off=0x{:x}\n",
                    blk.label, blk.id, blk.bc_offset
                ));
                for inst in &blk.insts {
                    match inst {
                        IrInst::Assign { dst, width, val } => {
                            s.push_str(&format!("    {} = {:?} {}\n", dst, width, val));
                        }
                        IrInst::GlobalAddr { dst, target } => {
                            s.push_str(&format!(
                                "    {} = global_addr @{} (va={:?})\n",
                                dst,
                                target.symbol_name(),
                                target.target_va().map(|v| format!("0x{:x}", v))
                            ));
                        }
                        IrInst::Alloca {
                            dst,
                            byte_size,
                            frame_offset,
                        } => {
                            s.push_str(&format!(
                                "    {} = alloca {}B (slot_off=0x{:x})\n",
                                dst, byte_size, frame_offset
                            ));
                        }
                        IrInst::BinOp {
                            op,
                            width,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            s.push_str(&format!(
                                "    {} = {:?}.{:?} {}, {}\n",
                                dst, op, width, lhs, rhs
                            ));
                        }
                        IrInst::Cast {
                            kind,
                            dst,
                            from_width,
                            to_width,
                            src,
                        } => {
                            s.push_str(&format!(
                                "    {} = {:?} {:?} {} to {:?}\n",
                                dst, kind, from_width, src, to_width
                            ));
                        }
                        IrInst::Load { dst, width, addr } => {
                            s.push_str(&format!("    {} = load {:?}, [{}]\n", dst, width, addr));
                        }
                        IrInst::Store { width, addr, val } => {
                            s.push_str(&format!("    store {:?} {}, [{}]\n", width, val, addr));
                        }
                        IrInst::Cmp {
                            op,
                            width,
                            dst,
                            lhs,
                            rhs,
                        } => {
                            s.push_str(&format!(
                                "    {} = cmp.{:?}.{:?} {}, {}\n",
                                dst, op, width, lhs, rhs
                            ));
                        }
                        IrInst::Select {
                            dst,
                            width,
                            cond,
                            true_val,
                            false_val,
                        } => {
                            s.push_str(&format!(
                                "    {} = select.{:?} {}, {}, {}\n",
                                dst, width, cond, true_val, false_val
                            ));
                        }
                        IrInst::CallNative {
                            dst,
                            ret_width,
                            callee,
                            args,
                        } => {
                            let arg_s: Vec<String> = args
                                .iter()
                                .map(|(v, w)| format!("{:?} {}", w, v))
                                .collect();
                            let cal_s = match callee {
                                CallCallee::Direct(t) => format!("@{}", t.symbol_name()),
                                CallCallee::Indirect(v) => format!("*({})", v),
                            };
                            if let Some(d) = dst {
                                s.push_str(&format!(
                                    "    {} = call {:?} {}({})\n",
                                    d,
                                    ret_width,
                                    cal_s,
                                    arg_s.join(", ")
                                ));
                            } else {
                                s.push_str(&format!(
                                    "    call {:?} {}({})\n",
                                    ret_width,
                                    cal_s,
                                    arg_s.join(", ")
                                ));
                            }
                        }
                        IrInst::Jump { target_label } => {
                            s.push_str(&format!("    br {}\n", target_label));
                        }
                        IrInst::CondJump {
                            cond,
                            true_label,
                            false_label,
                        } => {
                            s.push_str(&format!(
                                "    br_cond {}, {}, {}\n",
                                cond, true_label, false_label
                            ));
                        }
                        IrInst::Ret { val, width } => {
                            if let Some(v) = val {
                                s.push_str(&format!("    ret {:?} {}\n", width, v));
                            } else {
                                s.push_str("    ret void\n");
                            }
                        }
                    }
                }
            }
            s.push_str("}\n\n");
        }
        s
    }
}
