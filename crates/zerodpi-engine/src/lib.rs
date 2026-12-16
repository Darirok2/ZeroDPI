//! ZeroDPI native packet desync engine.
//!
//! Stages 2-3 provide:
//! - Zero-copy protocol parsers (`parser::tls` + Kyber multi-packet reassembly, `parser::http`, `parser::quic` v1/v2)
//! - Fast suffix/CIDR rule matcher with strict exclude-first precedence (`matcher`)
//! - Strongly-typed strategy genome with compatibility validator and SHA-256 cache hash (`genome`)
//! - Read-only seed importer from zapret `.bat` strategies and `.bin` payloads (`seed`)
//! - Zero-copy IPv4/IPv6 + TCP/UDP packet crafter & RFC 1071 checksums (`packet`)
//! - Bounded Conntrack + AutoTTL + Inbound Fake-RST Shield (`conntrack`)
//! - Pre-compiled policy & 0-ms lock-free hot-swap (`policy`)
//! - Packet desync pipeline (`desync`) and dynamic WinDivert 2.2.2 FFI (`windivert`)

pub mod conntrack;
pub mod desync;
pub mod genome;
pub mod hub_auth;
pub mod matcher;
pub mod packet;
pub mod parser;
pub mod policy;
pub mod process_map;
pub mod reflex;
pub mod seed;
pub mod trace;
pub mod windivert;

pub use conntrack::ConntrackTable;
pub use desync::{
    DesyncStats, LiveDesyncCounters, PacketAction, process_packet, process_packet_with_process,
    process_packet_with_reflex,
};
pub use genome::{
    BranchKind, BranchPolicy, DesyncAction, FoolingMode, IpIdMode, MAX_PAYLOAD_BYTES, SplitPos,
    StrategyGenome, validate_autottl_spec, validate_payload_ref,
};
pub use hub_auth::{
    OFFICIAL_HUB_PUBKEY_HEX, OFFICIAL_HUB_PUBKEYS_HEX, generate_nonce_hex, is_trusted_hub_pubkey,
    solve_pow_nonce, verify_hub_response_v2, verify_hub_signature,
};
pub use matcher::{HostMatcher, IpMatcher, MatchDecision, RuleMatcher};
pub use policy::{CompiledPolicy, LocalPolicyCache, PolicyHotSwap};
pub use process_map::{
    ProcessPolicyConfig, ProcessRole, ProcessSocketMap, SocketEndpointKey, SocketEntry,
};
pub use reflex::{
    LiveReflexTable, ReflexEntry, ReflexPromotionOutcome, ReflexReason, is_hard_protected_domain,
};
pub use seed::{SeedLibrary, builtin_fallback_seeds, import_zapret_seeds};
pub use trace::{PacketTraceInput, PacketTraceRing, TraceStatusSnapshot};
