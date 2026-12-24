// SPDX-License-Identifier: GPL-2.0-or-later
//! `remuled`, the remule daemon (MIGRATION_PLAN.md, phase 10): the client
//! run from an aMule config directory, as `amuled` runs.
//!
//! * [`config`]: an aMule config directory turned into a client's settings.
//! * [`client`]: the running client (also behind `remule download`).
//! * [`kad`]: a Kad node started from, and saved to, aMule's files.
//! * [`friends`]: the friend list, `emfriends.met`.
//! * [`firewall`]: whether others can reach us; answering Kad's firewall
//!   checks over TCP.
//! * [`applog`]: the log as External Connections read it.
//! * [`bootstrap`]: `nodes.dat` and server lists fetched over HTTP at start.
//! * [`http`]: one file over HTTP(S).
//! * [`server_conn`]: which eD2k server to log into next, and when.
//! * [`stats`]: the transfer statistics in `statistics.dat` and in the log.
//! * [`graphs`]: the history the statistics graphs are drawn from.
//! * [`ec`]: external connections, for `amulecmd` and `amulegui`.
//! * [`ec_search`]: searches over external connections.
//! * [`ec_servers`]: the server list and the networks over them.
//! * [`ec_shared`]: shared files over external connections.
//! * [`ec_stats`]: the statistics tree.
//! * [`ec_update`]: `amulegui`'s incremental updates, and the preferences.
//! * [`prefs`]: the preferences over external connections, kept in
//!   `amule.conf`.
//! * [`version_check`]: whether a newer release is out.

pub mod aich_evidence;
pub mod api_credentials;
pub mod applog;
pub mod autostart;
pub mod bootstrap;
pub mod chat_store;
pub mod client;
pub mod cmdline;
pub mod config;
pub mod cross_server;
pub mod cross_server_v6;
pub mod daemon;
pub mod dir_watch;
pub mod disk;
pub mod ec;
pub mod ec_clients;
pub mod ec_password;
pub mod ec_search;
pub mod ec_servers;
pub mod ec_shared;
pub mod ec_stats;
pub mod ec_update;
pub mod firewall;
pub mod friends;
pub mod geoip;
pub mod global_sources;
pub mod graphs;
pub mod helpers;
pub mod http;
pub mod instance_lock;
pub mod ipv6;
pub mod kad;
pub mod kad_rendezvous;
pub mod logfile;
pub mod media_parse;
pub mod media_probe;
pub mod nat_callback;
pub mod natt;
pub mod natt_stats;
/// `ED2KLinks`, read by the client (kept here under its old path).
pub use ed2k_formats::links_file;
pub mod onlinesig;
pub mod pcp;
pub mod pinhole;
pub mod power;
pub mod prefs;
pub mod process_usage;
pub mod server_asks;
pub mod server_conn;
pub mod server_stats;
pub mod server_udp;
pub mod stats;
pub mod udp_port;
pub mod upnp;
pub mod user_events;
pub mod version_check;

#[cfg(test)]
mod test_ports;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_applog;
#[cfg(test)]
mod tests_bootstrap;
#[cfg(test)]
mod tests_ec;
#[cfg(test)]
mod tests_ec_clients;
#[cfg(test)]
mod tests_ec_more;
#[cfg(test)]
mod tests_ec_search;
#[cfg(test)]
mod tests_ec_servers;
#[cfg(test)]
mod tests_ec_shared;
#[cfg(test)]
mod tests_ec_stats;
#[cfg(test)]
mod tests_ec_update;
#[cfg(test)]
mod tests_firewall;
#[cfg(test)]
mod tests_geoip;
#[cfg(test)]
mod tests_graphs;
#[cfg(test)]
mod tests_prefs;
#[cfg(test)]
mod tests_server_conn;
