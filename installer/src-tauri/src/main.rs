#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use zerodpi_setup_lib::install_ops::{perform_uninstall_with_options, silent_install};

fn main() {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--uninstall" => {
                if let Err(err) = perform_uninstall_with_options(true, None) {
                    eprintln!("Uninstall error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            "--silent-uninstall" => {
                if let Err(err) = perform_uninstall_with_options(false, None) {
                    eprintln!("Silent uninstall error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            "--silent-install" => {
                let Some(dir) = args.next() else {
                    eprintln!("Missing target directory after --silent-install");
                    std::process::exit(1);
                };
                if let Err(err) = silent_install(&PathBuf::from(dir)) {
                    eprintln!("Silent install error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            _ => {}
        }
    }

    let launched_as_uninstaller = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
        })
        .is_some_and(|stem| stem.contains("uninstall"));
    if launched_as_uninstaller {
        if let Err(err) = perform_uninstall_with_options(true, None) {
            eprintln!("Uninstall error: {err}");
            std::process::exit(1);
        }
        return;
    }

    zerodpi_setup_lib::run();
}
