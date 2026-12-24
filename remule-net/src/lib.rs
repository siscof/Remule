// SPDX-License-Identifier: GPL-2.0-or-later
//! remule's async networking runtime (MIGRATION_PLAN.md, phase 5), on tokio.
//!
//! * [`codec`]: eD2k TCP framing for `tokio_util::codec`.
//! * [`conn`]: a connection: obfuscation handshake, then a packet reader and
//!   writer that run apart, both throttled.
//! * [`egress`]: where our sockets bind and our connections leave from.
//! * [`throttle`]: the global upload and download buckets.
//! * [`limits`]: connection limits and a listener that honours them.
//! * [`udp`]: a throttled UDP socket.
//! * [`overhead`]: what the protocols cost besides file data.

pub mod codec;
pub mod conn;
pub mod egress;
pub mod interfaces;
pub mod limits;
pub mod overhead;
pub mod proxy;
pub mod quic;
pub mod routes;
pub mod socks_udp;
pub mod throttle;
pub mod udp;
pub mod udp6;
pub mod utp;

pub use codec::{CodecError, PacketCodec};
pub use conn::{establish, ConnConfig, Handshake, NetError, PacketReader, PacketWriter};
pub use egress::{peer_of, send_addr, unmap, Egress, ProxySetting};
pub use limits::{ConnectionLimiter, ConnectionLimits, Listener, Permit};
pub use overhead::Overhead;
pub use throttle::{Bandwidth, Priority, RateLimiter};
pub use udp::UdpEndpoint;

#[cfg(test)]
mod tests;
