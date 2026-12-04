// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule browse`: a peer's shared files ("View Files",
//! `CUpDownClient::RequestSharedFileList`), listed folder by folder, as
//! remuled's browse gets them: the uploader's browse over one connection.

use std::net::{SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed2k_server::SearchResult;
use ed2k_types::Md4Hash;
use remule_core::download_queue::{Action, Report};
use remule_core::shared::SharedFiles;
use remule_core::upload_queue::{UploadConfig, UploadQueue};
use remule_core::uploader::Uploader;
use remule_net::conn::{establish, ConnConfig, Handshake};
use remule_net::{Bandwidth, Priority};

/// The peer's files, each with the folder it listed it in, and its name.
pub async fn browse(
    peer: SocketAddrV4,
    user: Option<Md4Hash>,
    config: &Path,
    wait: Duration,
) -> Result<(String, Vec<(String, SearchResult)>), String> {
    std::fs::create_dir_all(config).map_err(|e| format!("{}: {e}", config.display()))?;
    let hash = remuled::config::user_hash(config)?;
    let shares = SharedFiles::load(config).map_err(|e| format!("{}: {e}", config.display()))?;
    let mut ours = ed2k_peer::Hello::amule(hash, 0, 0, "remule");
    ours.misc2 = Some(ed2k_peer::hello::MiscOptions2::amule(0, Default::default()));
    let mut up = Uploader::new(
        ours,
        None,
        Arc::new(Mutex::new(shares)),
        UploadQueue::new(UploadConfig::default()),
        None,
    );
    let now = Instant::now();
    let actions = up.browse(1, peer, user, user.is_some(), now, &mut || 1);
    let Some(Action::Connect { obfuscate_for, .. }) = actions.into_iter().next() else {
        return Err("no connection to make".into());
    };
    let deadline = tokio::time::Instant::now() + wait;
    let tcp = tokio::time::timeout_at(
        deadline,
        tokio::net::TcpStream::connect(SocketAddr::V4(peer)),
    )
    .await
    .map_err(|_| format!("{peer}: no answer"))?
    .map_err(|e| format!("{peer}: {e}"))?;
    let handshake = match obfuscate_for {
        Some(target) => Handshake::Client {
            target,
            max_padding: remule_net::conn::DEFAULT_MAX_PADDING,
        },
        None => Handshake::Plain,
    };
    let config = ConnConfig::new(Arc::new(Bandwidth::unlimited()));
    let (mut reader, mut writer) =
        tokio::time::timeout_at(deadline, establish(tcp, handshake, config))
            .await
            .map_err(|_| format!("{peer}: no answer"))?
            .map_err(|e| format!("{peer}: {e}"))?;
    let mut todo = up.connected(1, Instant::now());
    loop {
        for a in std::mem::take(&mut todo) {
            match a {
                Action::Send { packets, .. } => {
                    for p in packets {
                        writer
                            .send(&p, Priority::Control)
                            .await
                            .map_err(|e| format!("{peer}: {e}"))?;
                    }
                }
                Action::Report(Report::Browsed { name, files, .. }) => {
                    return Ok((name, files.0));
                }
                Action::Report(Report::BrowseFailed { why, .. }) => {
                    return Err(format!("{peer}: {why}"));
                }
                _ => {}
            }
        }
        let p = match tokio::time::timeout_at(deadline, reader.recv()).await {
            Err(_) => return Err(format!("{peer}: no list within {} s", wait.as_secs())),
            Ok(Ok(Some(p))) => p,
            Ok(Ok(None)) | Ok(Err(_)) => {
                todo = up.closed(1);
                continue;
            }
        };
        todo = up.packet(1, p, Instant::now());
    }
}

/// `remule browse`: the list, by folder.
pub async fn run(
    peer: SocketAddrV4,
    user: Option<Md4Hash>,
    config: &Path,
    wait: Duration,
    links: bool,
) -> Result<(), String> {
    let (name, mut files) = browse(peer, user, config, wait).await?;
    files.sort_by(|a, b| (&a.0, &a.1.name).cmp(&(&b.0, &b.1.name)));
    let who = if name.is_empty() {
        peer.to_string()
    } else {
        format!("{name} ({peer})")
    };
    println!("{who} shares {} files", files.len());
    let mut last: Option<&str> = None;
    for (dir, f) in &files {
        if last != Some(dir.as_str()) {
            if !dir.is_empty() {
                println!("{dir}:");
            }
            last = Some(dir.as_str());
        }
        let indent = if dir.is_empty() { "" } else { "  " };
        if links {
            println!(
                "{indent}ed2k://|file|{}|{}|{}|/",
                f.name.replace('|', "_"),
                f.size,
                f.hash
            );
        } else {
            println!("{indent}{}  {}  {}", f.hash, f.size, f.name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nobody listening: an error naming the peer, not a hang.
    #[tokio::test]
    async fn a_peer_not_there_is_an_error() {
        let dir = std::env::temp_dir().join(format!("remule-browse-test-{}", std::process::id()));
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = match free.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(_) => unreachable!(),
        };
        drop(free);
        let e = browse(addr, None, &dir, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(e.starts_with(&addr.to_string()), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
