//! Scan Report Generator & `源so` Stager.

use crate::scanner::assets_scan::AssetsScanResult;
use crate::scanner::axml::ManifestReport;
use crate::scanner::dex_scan::DexScanOverview;
use crate::scanner::elf_scan::SoScanRecord;
use crate::util::json_fmt::{jstr, jstr_list};
use std::fs;
use std::path::Path;

pub struct ApkFullScan {
    pub apk_folder_name: String,
    pub manifest: ManifestReport,
    pub assets: AssetsScanResult,
    pub sos: Vec<SoScanRecord>,
    pub dex: DexScanOverview,
    pub staged_sos: Vec<String>,
    pub recovered_hidden_dex_path: Option<String>,
}

pub fn archive_and_write_outputs(
    ne_root: &Path,
    apk_root: &Path,
    scan: &mut ApkFullScan,
) -> std::io::Result<()> {
    let mid_dir = ne_root.join("中间产物").join(&scan.apk_folder_name);
    let src_so_dir = ne_root.join("源so").join(&scan.apk_folder_name);
    fs::create_dir_all(&mid_dir)?;
    fs::create_dir_all(&src_so_dir)?;

    for so in &scan.sos {
        if so.severity_tier == "CRITICAL_PACKER_OR_VM"
            || so.severity_tier == "HIGH_DEX2C_OR_OBFUSCATION"
        {
            let src_fp = apk_root.join(so.rel_path.replace('/', "\\"));
            let dst_name = if so.rel_path.starts_with("assets/") {
                format!("assets__{}", so.file_name)
            } else if so.rel_path.starts_with("lib/arm64-v8a/") {
                so.file_name.clone()
            } else if let Some(rest) = so.rel_path.strip_prefix("lib/") {
                let abi = rest.split('/').next().unwrap_or("other");
                format!("{}__{}", abi, so.file_name)
            } else {
                so.file_name.clone()
            };
            let dst_fp = src_so_dir.join(&dst_name);
            let need_copy = match fs::metadata(&dst_fp) {
                Ok(m) => m.len() != so.size,
                Err(_) => true,
            };
            if need_copy && src_fp.exists() {
                fs::copy(&src_fp, &dst_fp)?;
            }
            scan.staged_sos.push(dst_fp.to_string_lossy().into_owned());
        }
    }

    if let Some((_, ref dec_bytes)) = scan.assets.decrypted_hidden_dex {
        let out_dex = mid_dir.join("_ntcfgss_recovered.dex");
        fs::write(&out_dex, dec_bytes)?;
        scan.recovered_hidden_dex_path = Some(out_dex.to_string_lossy().into_owned());
    }

    {
        let mut s = String::from("[\n");
        for (idx, hit) in scan.dex.vmp_methods.iter().enumerate() {
            let vm_id_str = hit
                .inferred_vm_id
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".into());
            s.push_str(&format!(
                "  {{\"dex\": {}, \"class\": {}, \"method\": {}, \"shorty\": {}, \"inferred_vm_id\": {}, \"code_offset\": \"0x{:x}\", \"insns_u16_len\": {}}}",
                jstr(&hit.dex_source),
                jstr(&hit.class_name),
                jstr(&hit.method_name),
                jstr(&hit.shorty),
                vm_id_str,
                hit.code_offset,
                hit.insns_u16_len
            ));
            if idx + 1 < scan.dex.vmp_methods.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("]\n");
        fs::write(mid_dir.join("dex_vmp_ledger.json"), s)?;
    }

    {
        let mut s = String::from("[\n");
        for (idx, hit) in scan.dex.dex2c_methods.iter().enumerate() {
            s.push_str(&format!(
                "  {{\"dex\": {}, \"class\": {}, \"method\": {}, \"shorty\": {}, \"jni_symbol\": {}}}",
                jstr(&hit.dex_source),
                jstr(&hit.class_name),
                jstr(&hit.method_name),
                jstr(&hit.shorty),
                jstr(&hit.jni_symbol)
            ));
            if idx + 1 < scan.dex.dex2c_methods.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("]\n");
        fs::write(mid_dir.join("dex2c_ledger.json"), s)?;
    }

    {
        let mut j = String::with_capacity(65536);
        j.push_str("{\n");
        j.push_str(&format!("  \"apk_folder\": {},\n", jstr(&scan.apk_folder_name)));
        j.push_str("  \"manifest\": {\n");
        j.push_str(&format!("    \"package\": {},\n", jstr(&scan.manifest.package_name)));
        j.push_str(&format!("    \"version_name\": {},\n", jstr(&scan.manifest.version_name)));
        j.push_str(&format!("    \"application_entry\": {},\n", jstr(&scan.manifest.application_name)));
        j.push_str(&format!("    \"unifix_stub_app\": {},\n", jstr(&scan.manifest.unifix_application_class)));
        j.push_str(&format!("    \"real_application\": {},\n", jstr(&scan.manifest.real_application_class)));
        j.push_str(&format!("    \"shell_hits\": {}\n", jstr_list(&scan.manifest.shell_hits)));
        j.push_str("  },\n");

        j.push_str("  \"assets_hits\": [\n");
        for (i, a) in scan.assets.hits.iter().enumerate() {
            j.push_str(&format!(
                "    {{\"path\": {}, \"size\": {}, \"entropy\": {:.3}, \"category\": {}, \"detail\": {}}}",
                jstr(&a.rel_path),
                a.size,
                a.entropy,
                jstr(&a.category),
                jstr(&a.detail)
            ));
            if i + 1 < scan.assets.hits.len() {
                j.push(',');
            }
            j.push('\n');
        }
        j.push_str("  ],\n");

        j.push_str("  \"dex_summaries\": [\n");
        for (i, d) in scan.dex.dex_files.iter().enumerate() {
            j.push_str(&format!(
                "    {{\"dex\": {}, \"hidden_payload\": {}, \"size\": {}, \"version\": {}, \"classes\": {}, \"methods\": {}, \"native_methods\": {}, \"native_clinit\": {}, \"nop_extracted\": {}, \"vmp_rl_methods\": {}, \"dex2c_methods\": {}, \"shell_classes\": {}, \"obf_helpers\": {}, \"nep_bridges\": {}, \"classifications\": {}}}",
                jstr(&d.dex_name),
                d.is_hidden_shell_payload,
                d.size_bytes,
                jstr(&d.dex_version),
                d.class_count,
                d.method_count,
                d.total_native_methods,
                d.native_clinit_count,
                d.nop_extracted_count,
                d.vmp_rl_method_count,
                d.dex2c_matched_count,
                d.shell_classes_count,
                d.shell_obf_helper_classes_count,
                jstr_list(&d.nep_bridge_classes),
                jstr_list(&d.classifications)
            ));
            if i + 1 < scan.dex.dex_files.len() {
                j.push(',');
            }
            j.push('\n');
        }
        j.push_str("  ],\n");

        let flagged_sos: Vec<&SoScanRecord> = scan
            .sos
            .iter()
            .filter(|s| s.severity_tier != "CLEAN")
            .collect();
        j.push_str(&format!("  \"total_so_scanned\": {},\n", scan.sos.len()));
        j.push_str(&format!("  \"flagged_so_count\": {},\n", flagged_sos.len()));
        j.push_str("  \"flagged_sos\": [\n");
        for (i, so) in flagged_sos.iter().enumerate() {
            let ibr_vas: Vec<String> = so
                .nep_ibr_sample_vas
                .iter()
                .map(|v| format!("0x{:x}", v))
                .collect();
            let cff_vas: Vec<String> = so
                .ollvm_cff_sample_vas
                .iter()
                .map(|v| format!("0x{:x}", v))
                .collect();
            let unpacker_va_str = so
                .nep_so_unpacker_stub_va
                .map(|v| format!("\"0x{:x}\"", v))
                .unwrap_or_else(|| "null".into());
            let pt_json: Vec<String> = so
                .pt_loads
                .iter()
                .map(|p| {
                    format!(
                        "{{\"idx\":{},\"off\":\"0x{:x}\",\"va\":\"0x{:x}\",\"filesz\":\"0x{:x}\",\"memsz\":\"0x{:x}\",\"flags\":{},\"rwx\":{},\"ent\":{:.3}}}",
                        p.index, p.offset, p.vaddr, p.filesz, p.memsz, jstr(&p.flags_str), p.is_rwx, p.entropy
                    )
                })
                .collect();
            j.push_str(&format!(
                "    {{\"path\": {}, \"size\": {}, \"sha256_16\": {}, \"arch\": {}, \"is_64bit\": {}, \"tier\": {}, \"entry_va\": \"0x{:x}\", \"unpacker_stub_va\": {}, \"has_text_sec\": {}, \"sh_zeroed\": \"{}/{}\", \"shstr_xor_0xbb\": {}, \"decoded_sections_sample\": {}, \"pt_loads\": [{}], \"exports\": {}, \"imports\": {}, \"java_exports\": {}, \"java_exports_sample\": {}, \"obf_exports\": {}, \"init_array\": {}, \"non_plt_br\": {}, \"plt_br\": {}, \"ret\": {}, \"svc\": {}, \"nep_encrypted_ibr_vm\": {}, \"nep_ibr_sample_vas\": {}, \"ollvm_cff_csels\": {}, \"ollvm_cff_sample_vas\": {}, \"ollvm_bcf_xy\": {}, \"ollvm_datadiv\": {}, \"full_reg_save_stubs\": {}, \"markers\": {}, \"classifications\": {}}}",
                jstr(&so.rel_path),
                so.size,
                jstr(&so.sha256_prefix),
                jstr(&so.arch),
                so.is_64bit,
                jstr(&so.severity_tier),
                so.entry_va,
                unpacker_va_str,
                so.has_text_section,
                so.sh_zeroed_count,
                so.sh_num,
                so.shstr_xor_0xbb,
                jstr_list(&so.decoded_sections_sample),
                pt_json.join(", "),
                so.export_count,
                so.import_count,
                so.java_export_count,
                jstr_list(&so.java_exports_sample),
                so.obfuscated_export_count,
                so.init_array_count,
                so.non_plt_br_count,
                so.plt_br_count,
                so.ret_count,
                so.svc_count,
                so.nep_encrypted_ibr_vm_count,
                jstr_list(&ibr_vas),
                so.ollvm_cff_csel_count,
                jstr_list(&cff_vas),
                so.ollvm_bcf_xy_count,
                so.ollvm_datadiv_count,
                so.full_reg_save_stub_count,
                jstr_list(&so.string_markers),
                jstr_list(&so.classifications)
            ));
            if i + 1 < flagged_sos.len() {
                j.push(',');
            }
            j.push('\n');
        }
        j.push_str("  ]\n}\n");
        fs::write(mid_dir.join("scan_report.json"), j)?;
    }

    {
        let mut md = String::with_capacity(32768);
        md.push_str(&format!(
            "# NEP 安卓壳与虚拟化特征扫描报告：`{}`\n\n",
            scan.apk_folder_name
        ));
        md.push_str("## 1. Manifest 与启动代理链 (AXML)\n\n");
        md.push_str(&format!("- **Package**: `{}` (versionName=`{}`, versionCode=`{}`)\n", scan.manifest.package_name, scan.manifest.version_name, scan.manifest.version_code));
        md.push_str(&format!("- **Application Entry**: `{}`\n", scan.manifest.application_name));
        if !scan.manifest.unifix_application_class.is_empty() {
            md.push_str(&format!("- **NEP Shell Stub (`UNIFIX_APPLICATION_CLASS_NAME`)**: `{}`\n", scan.manifest.unifix_application_class));
        }
        if !scan.manifest.real_application_class.is_empty() {
            md.push_str(&format!("- **Real Application (`APPLICATION_CLASS_NAME`)**: `{}`\n", scan.manifest.real_application_class));
        }
        md.push_str("\n## 2. SO 命中清单\n\n");
        md.push_str("| 级别 | SO 路径 | 架构 | 大小 | Entry VA | 节表清零 | `.shstrtab` XOR 0xBB | NEP 加密跳表 VM | OLLVM CFF | OLLVM BCF | `datadiv` | 命中分类 |\n");
        md.push_str("|---|---|---|---:|---|---|---|---:|---:|---:|---:|---|\n");
        for so in scan.sos.iter().filter(|s| s.severity_tier != "CLEAN") {
            md.push_str(&format!(
                "| `{}` | `{}` | {} | {} | `0x{:x}` | `{}/{}` | `{}` | **{}** | **{}** | **{}** | {} | {} |\n",
                so.severity_tier,
                so.rel_path,
                so.arch,
                so.size,
                so.entry_va,
                so.sh_zeroed_count,
                so.sh_num,
                so.shstr_xor_0xbb,
                so.nep_encrypted_ibr_vm_count,
                so.ollvm_cff_csel_count,
                so.ollvm_bcf_xy_count,
                so.ollvm_datadiv_count,
                so.classifications.join("<br>")
            ));
        }
        fs::write(mid_dir.join("scan_report.md"), md)?;
    }

    Ok(())
}
