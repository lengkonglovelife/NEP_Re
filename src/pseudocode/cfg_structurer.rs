//! Control-Flow Graph Structurer for Readable C Pseudocode Generation.
//! Eliminates unreferenced labels, suppresses redundant fallthrough `goto L_next;` jumps when
//! `L_next` immediately follows in layout order, and folds `CondJump` whose false-branch (or
//! true-branch) falls straight through into clean `if (cond) { goto L_target; }` statements!

use crate::ir::types::{IrFunction, IrInst};
use std::collections::HashSet;

pub struct FunctionStructureHints {
    /// Set of block labels that are targeted by at least one non-fallthrough branch
    pub referenced_labels: HashSet<String>,
}

pub fn compute_structure_hints(func: &IrFunction) -> FunctionStructureHints {
    let mut referenced = HashSet::new();
    for (idx, blk) in func.blocks.iter().enumerate() {
        let next_lbl = func.blocks.get(idx + 1).map(|b| b.label.as_str());
        for inst in &blk.insts {
            match inst {
                IrInst::Jump { target_label } => {
                    if Some(target_label.as_str()) != next_lbl {
                        referenced.insert(target_label.clone());
                    }
                }
                IrInst::CondJump {
                    true_label,
                    false_label,
                    ..
                } => {
                    if Some(true_label.as_str()) != next_lbl {
                        referenced.insert(true_label.clone());
                    }
                    if Some(false_label.as_str()) != next_lbl {
                        referenced.insert(false_label.clone());
                    }
                }
                _ => {}
            }
        }
    }
    FunctionStructureHints {
        referenced_labels: referenced,
    }
}
