pub mod config;
pub mod driver;
pub mod packet;
pub mod proc;
pub mod router;
pub mod relay;
pub mod dns;
pub mod udp;
pub mod ffi;
mod wfp;
mod ghost_lane;

pub use driver::{detect_physical_adapter, PhysicalAdapterInfo, TunnelEngine, WintunAdapter, WintunSession};
pub use ffi::{zeltun_get_stats, zeltun_set_options, zeltun_set_rules, zeltun_start, zeltun_stop};
pub use packet::{calc_ipv4_checksum, rewrite_inbound_tcp, rewrite_outbound_tcp, SESSIONS};
pub use proc::RESOLVER;
pub use relay::{dial_direct_tcp, dial_socks5_tcp};
pub use router::{RouteAction, SplitMode, SplitRouter};
