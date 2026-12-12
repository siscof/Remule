// SPDX-License-Identifier: GPL-2.0-or-later
//! The `remule` command-line tool. Each subcommand is a module, so it can be
//! tested without spawning the binary.

pub mod browse;
pub mod cas;
pub mod download;
pub mod ed2k;
pub mod import;
pub mod inspect;
pub mod kad;
pub mod mldonkey;
pub mod scripts;
pub mod server;
pub mod share;
pub mod view;
