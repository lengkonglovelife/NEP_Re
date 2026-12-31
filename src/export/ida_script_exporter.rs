//! IDA Pro 7.x / 8.x / 9.x IDAPython One-Click Annotation Script Exporter.
//! Generates `ida_apply_nep_annotations.py` for each unpacked APK so opening any recovered `.so`
//! (`libnep_devirt_arm64.so`, `libandroidmainruns.so`, `libunisec_unpacked_deobf.so`, `libGame_unpacked.so`)
//! in IDA Pro automatically applies function renames, decrypted string comments, and DEX2C Java call-site annotations!

use crate::dex_vmp::dex2c_call_lifter::Dex2cDecompiledMethod;
use crate::recovery::elf_symtab_builder::ElfSymbolDef;

fn py_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

pub fn generate_ida_annotation_script(
    apk_folder: &str,
    nep_syms: &[ElfSymbolDef],
    dex2c_methods: &[Dex2cDecompiledMethod],
    decrypted_so_strings: &[(String, Vec<(u64, String)>)],
) -> String {
    let mut py = String::with_capacity(32768);
    py.push_str("#!/usr/bin/env python3\n");
    py.push_str(&format!(
        "\"\"\"Auto-generated IDA Pro 9.x Annotation Script by nep_workbench v2.0.0 for {}\"\"\"\n",
        apk_folder
    ));
    py.push_str("import ida_bytes, ida_funcs, ida_name, ida_nalt, idc\n\n");
    py.push_str("def set_sym(ea, name):\n");
    py.push_str("    ida_funcs.add_func(ea)\n");
    py.push_str("    ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)\n\n");
    py.push_str("def set_cmt(ea, text):\n");
    py.push_str("    idc.set_cmt(ea, text, 0)\n\n");

    // 1. `libnep` symbols
    py.push_str("NEP_SYMBOLS = [\n");
    for sym in nep_syms {
        if sym.va > 0 {
            py.push_str(&format!("    (0x{:x}, \"{}\"),\n", sym.va, py_escape(&sym.name)));
        }
    }
    py.push_str("]\n\n");

    // 2. `libandroidmainruns.so` DEX2C functions, decrypted XOR literals & call sites
    py.push_str("DEX2C_FUNCS = [\n");
    for m in dex2c_methods {
        let label = format!("{}->{} ({})", m.class_name, m.method_name, m.shorty);
        py.push_str(&format!(
            "    (0x{:x}, \"{}\", \"{}\"),\n",
            m.native_va,
            py_escape(&m.jni_symbol),
            py_escape(&label)
        ));
    }
    py.push_str("]\n\n");

    py.push_str("DEX2C_COMMENTS = [\n");
    for m in dex2c_methods {
        for (va, lit) in &m.decrypted_literals {
            py.push_str(&format!(
                "    (0x{:x}, \"[DEX2C_STR] {}\"),\n",
                va,
                py_escape(lit)
            ));
        }
        for cs in &m.call_chain {
            py.push_str(&format!(
                "    (0x{:x}, \"[{}] {}\"),\n",
                cs.call_va,
                py_escape(&cs.kind),
                py_escape(&cs.target_summary)
            ));
        }
    }
    py.push_str("]\n\n");

    // 3. OLLVM decrypted strings per SO
    py.push_str("OLLVM_STRINGS = {\n");
    for (so_name, entries) in decrypted_so_strings {
        let stem = so_name.trim_end_matches(".so");
        py.push_str(&format!("    \"{}\": [\n", py_escape(stem)));
        for (va, txt) in entries.iter().take(200) {
            py.push_str(&format!("        (0x{:x}, \"[OLLVM_STR] {}\"),\n", va, py_escape(txt)));
        }
        py.push_str("    ],\n");
    }
    py.push_str("}\n\n");

    py.push_str(
        "def main():\n\
         \x20   root = ida_nalt.get_root_filename().lower()\n\
         \x20   applied = 0\n\
         \x20   if \"libnep\" in root:\n\
         \x20       for ea, nm in NEP_SYMBOLS:\n\
         \x20           set_sym(ea, nm)\n\
         \x20           applied += 1\n\
         \x20   if \"androidmainruns\" in root:\n\
         \x20       for ea, nm, desc in DEX2C_FUNCS:\n\
         \x20           set_sym(ea, nm)\n\
         \x20           idc.set_func_cmt(ea, desc, 1)\n\
         \x20           applied += 1\n\
         \x20       for ea, cmt in DEX2C_COMMENTS:\n\
         \x20           set_cmt(ea, cmt)\n\
         \x20           applied += 1\n\
         \x20   for stem, items in OLLVM_STRINGS.items():\n\
         \x20       if stem.lower() in root:\n\
         \x20           for ea, cmt in items:\n\
         \x20               set_cmt(ea, cmt)\n\
         \x20               applied += 1\n\
         \x20   print(f\"[nep_workbench v2.0.0] Applied {applied} annotations to {root}\")\n\n\
         if __name__ == \"__main__\":\n\
         \x20   main()\n",
    );
    py
}
