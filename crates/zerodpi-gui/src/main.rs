//! ZeroDPI Desktop (`zerodpi-gui`) entrypoint launching the local 7-tab Tactical Deck UI.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::oneshot;
use zerodpi_gui::server::{GuiConfig, GuiServer};
use zerodpi_tray::ipc_client::CONTROL_PIPE_NAME;

#[derive(Debug, Parser)]
#[command(
    name = "zerodpi-gui",
    version,
    about = "ZeroDPI Desktop 7-tab Tactical Deck launcher"
)]
struct CliArgs {
    /// Loopback port for the local GUI HTTP server (0 chooses a free ephemeral port).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Root directory containing `config.yaml`, `lists/`, and `zerodpi.exe`.
    #[arg(long, default_value = ".")]
    zapret_dir: PathBuf,

    /// Windows Named Pipe endpoint.
    #[arg(long, default_value = CONTROL_PIPE_NAME)]
    pipe: String,

    /// Print the authenticated URL without opening a browser app window.
    #[arg(long)]
    no_open: bool,
}

#[cfg(windows)]
fn open_app_window(url: &str) {
    use std::process::Command;
    let candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ];
    for bin in candidates {
        if std::path::Path::new(bin).is_file()
            && Command::new(bin)
                .arg(format!("--app={url}"))
                .arg("--window-size=1280,820")
                .spawn()
                .is_ok()
        {
            return;
        }
    }
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

#[cfg(not(windows))]
fn open_app_window(_url: &str) {}

fn main() -> Result<()> {
    let args = CliArgs::parse();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port);
    let config = GuiConfig::with_random_token(bind_addr, args.zapret_dir, Some(args.pipe))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let server = rt.block_on(GuiServer::bind(config))?;
    let url = server.auth_url();
    println!("[zerodpi-gui] Tactical Deck UI: {url}");

    if !args.no_open {
        open_app_window(&url);
    }

    let (tx, rx) = oneshot::channel::<()>();
    rt.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(());
        }
    });

    rt.block_on(server.run_until_shutdown(rx))
}
