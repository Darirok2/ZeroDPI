//! ZeroDPI system tray application (`zerodpi-tray`) with authenticated loopback HTTP bridge.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::oneshot;

use zerodpi_tray::ipc_client::CONTROL_PIPE_NAME;
use zerodpi_tray::local_bridge::{
    BridgeConfig, DEFAULT_BRIDGE_ADDR, LocalBridgeServer, generate_bearer_token, save_token_file,
    validate_loopback_addr,
};

#[derive(Debug, Parser)]
#[command(
    name = "zerodpi-tray",
    version,
    about = "ZeroDPI Win32 system tray status app and browser extension loopback bridge"
)]
struct CliArgs {
    /// Windows Named Pipe control endpoint.
    #[arg(long, default_value = CONTROL_PIPE_NAME)]
    pipe: String,

    /// Loopback HTTP bridge bind address.
    #[arg(long, default_value = DEFAULT_BRIDGE_ADDR)]
    bridge_addr: String,

    /// Root directory containing `lists/` (list-general-user.txt, list-exclude-user.txt).
    #[arg(long, default_value = ".")]
    zapret_dir: PathBuf,

    /// Run only the authenticated loopback HTTP bridge without creating a tray window.
    #[arg(long)]
    headless_bridge: bool,

    /// Optional path to save the generated 256-bit Bearer token.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = CliArgs::parse();

    let bind_addr: SocketAddr = args
        .bridge_addr
        .parse()
        .with_context(|| format!("invalid --bridge-addr '{}'", args.bridge_addr))?;
    validate_loopback_addr(bind_addr)?;

    let bearer_token = generate_bearer_token()?;
    if let Some(token_path) = args.token_file.as_deref() {
        save_token_file(token_path, &bearer_token)?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let bridge_cfg = BridgeConfig {
        bind_addr,
        zapret_dir: args.zapret_dir.clone(),
        pipe_name: Some(args.pipe.clone()),
        bearer_token: bearer_token.clone(),
    };

    let server = rt.block_on(LocalBridgeServer::bind(bridge_cfg))?;
    let bound_addr = server.local_addr();
    eprintln!("[zerodpi-tray] loopback bridge listening on http://{bound_addr}");
    if let Some(token_path) = args.token_file.as_deref() {
        eprintln!(
            "[zerodpi-tray] bearer token saved to {}",
            token_path.display()
        );
    } else {
        eprintln!("[zerodpi-tray] bearer token: {bearer_token}");
    }

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let bridge_task = rt.spawn(async move { server.run_until_shutdown(shutdown_rx).await });

    #[cfg(windows)]
    let use_headless = args.headless_bridge;
    #[cfg(not(windows))]
    let use_headless = true;

    if use_headless {
        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        let _ = shutdown_tx.send(());
        rt.block_on(bridge_task)??;
        return Ok(());
    }

    #[cfg(windows)]
    {
        let tray_shutdown = zerodpi_tray::tray_win::TrayShutdownHandle::new();
        let tray_shutdown_ctrlc = tray_shutdown.clone();
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tray_shutdown_ctrlc.request_close();
            }
        });

        let tray_res = zerodpi_tray::tray_win::run_tray_loop(Some(args.pipe), tray_shutdown);
        let _ = shutdown_tx.send(());
        let bridge_res = rt.block_on(bridge_task)?;
        tray_res?;
        bridge_res?;
    }

    Ok(())
}
