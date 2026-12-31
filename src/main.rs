//! `nep_workbench` v2.0.0 — Modular Rust NEP (NetEase Protect / YiDun) Android
//! De-virtualization, Nested CFF Deflattening, DEX-VMP Restoration & `NEP-IR` -> Native ARM64 Compiler.

mod arm64_codegen;
mod dex_vmp;
mod export;
mod ir;
mod nep_vm;
mod pipeline;
mod pseudocode;
mod recovery;
mod scanner;
mod util;
mod verify;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut ne_root = PathBuf::from(r"D:\germini\NE");
    let mut mode = "all".to_string();
    let mut target_filter: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "scan" | "recover" | "all" => {
                mode = args[i].clone();
                i += 1;
            }
            "--root" if i + 1 < args.len() => {
                ne_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: nep_workbench [scan|recover|all] [--root D:\\germini\\NE] [--target <substr>]"
                );
                return;
            }
            other => {
                target_filter = Some(other.to_string());
                i += 1;
            }
        }
    }

    let targets = pipeline::runner::discover_unpacked_apks(&ne_root, target_filter.as_deref());
    println!(
        "[nep_workbench v2.0.0] Mode={} | Workspace={} | Targets={}",
        mode,
        ne_root.display(),
        targets.len()
    );

    let t0 = Instant::now();
    for apk_dir in &targets {
        let folder = apk_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        match mode.as_str() {
            "scan" => {
                if let Err(e) = pipeline::runner::run_scan_phase(&ne_root, apk_dir) {
                    eprintln!("[!] Scan error on {}: {}", folder, e);
                }
            }
            "recover" => {
                let rec_dex_path = ne_root
                    .join("中间产物")
                    .join(&folder)
                    .join("_ntcfgss_recovered.dex");
                let hidden_dex = fs::read(&rec_dex_path)
                    .ok()
                    .map(|b| ("assets/_ntcfgss.dat".to_string(), b));
                let dex = scanner::dex_scan::scan_all_dexes(apk_dir, hidden_dex.as_ref());
                if let Err(e) = pipeline::runner::run_recover_and_upgrade_phase(
                    &ne_root,
                    apk_dir,
                    &folder,
                    &dex.vmp_methods,
                    &dex.dex2c_methods,
                ) {
                    eprintln!("[!] Recover error on {}: {}", folder, e);
                }
            }
            _ => match pipeline::runner::run_scan_phase(&ne_root, apk_dir) {
                Ok(scan_res) => {
                    if let Err(e) = pipeline::runner::run_recover_and_upgrade_phase(
                        &ne_root,
                        apk_dir,
                        &folder,
                        &scan_res.dex.vmp_methods,
                        &scan_res.dex.dex2c_methods,
                    ) {
                        eprintln!("[!] Recover error on {}: {}", folder, e);
                    }
                }
                Err(e) => eprintln!("[!] Scan error on {}: {}", folder, e),
            },
        }
    }

    println!("========================================================================");
    println!("[+] All requested tasks finished in {:.2?}", t0.elapsed());
}
