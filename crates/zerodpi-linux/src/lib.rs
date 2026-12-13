//! ZeroDPI Stage 8 Linux router crate (`NFQUEUE` + `nftables` + `tg-ws-proxy`).

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
