// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule`: command-line tools for the Rust port of aMule.
//!
//!     remule inspect [DIR] [-v] [--temp-dir DIR] [--write OUT]
//!     remule hash FILE... [-v]
//!     remule search TERMS --server IP:PORT [--obfuscate] [--type T] [--min-size S] ...
//!     remule ping IP:PORT
//!     remule kad [--nodes nodes.dat] [--search TERMS]... [--source HASH:SIZE]... [--duration S]
//!     remule share DIR... [--config DIR] [--links]
//!     remule download [LINK]... --temp DIR --incoming DIR [--server IP:PORT]... [--kad DIR] [--share DIR]...

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use ed2k_types::tags::FileType;
use remule_cli::inspect::{self, Outcome};
use remule_cli::{download, ed2k, import, kad, server, share};

#[derive(Parser)]
#[command(
    name = "remule",
    version,
    about = "Command-line tools for remule, a Rust port of aMule"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read every file of an aMule config directory and check that remule
    /// writes each one back byte for byte.
    Inspect {
        /// The config directory (default: ~/.aMule).
        dir: Option<PathBuf>,
        /// List entries, not just counts.
        #[arg(short, long)]
        verbose: bool,
        /// Where the .part.met files are (default: amule.conf's TempDir, else DIR/Temp).
        #[arg(long)]
        temp_dir: Option<PathBuf>,
        /// Write remule's re-encoding of each file into this directory, to diff.
        #[arg(long, value_name = "OUT")]
        write: Option<PathBuf>,
    },
    /// Hash files as aMule does and print their ed2k links (with the AICH root).
    Hash {
        /// The files to hash.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Also list the part hashes.
        #[arg(short, long)]
        verbose: bool,
        /// Add the part hashes to the link (`p=`), as aLinkCreator's
        /// `--parthashes`
        #[arg(short = 'p', long = "parthashes")]
        part_hashes: bool,
    },
    /// Log into an eD2k server, search it and print the results.
    Search {
        /// What to look for: words, AND / OR / NOT, (groups), "quoted words".
        query: String,
        /// The server, IP:PORT (with --obfuscate, its obfuscation port if it has one).
        #[arg(long, short)]
        server: SocketAddr,
        /// Use the obfuscated (DH + RC4) handshake.
        #[arg(long)]
        obfuscate: bool,
        /// File type: Audio, Video, Image, Document, Program, Archive, CdImage.
        #[arg(long = "type", value_parser = server::parse_file_type)]
        file_type: Option<FileType>,
        /// Smallest size: bytes, or with K, M, G.
        #[arg(long, value_parser = server::parse_size, default_value = "0")]
        min_size: u64,
        /// Largest size.
        #[arg(long, value_parser = server::parse_size, default_value = "0")]
        max_size: u64,
        /// File extension, without the dot.
        #[arg(long, default_value = "")]
        ext: String,
        /// Ask for more results up to this many times, while the server has more.
        #[arg(long, default_value_t = 0)]
        more: usize,
        /// Print at most this many results.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// The nick to log in with.
        #[arg(long, default_value = "remule")]
        nick: String,
        /// The TCP port to tell the server (nothing listens on it: expect a LowID).
        #[arg(long, default_value_t = 4662)]
        port: u16,
        /// Also print each result's ed2k link.
        #[arg(short, long)]
        verbose: bool,
        /// A global search: also ask these servers (IP:PORT, repeat) over UDP,
        /// one every 750 ms after the TCP search (obfuscated with --obfuscate,
        /// where a server supports it).
        #[arg(long)]
        global: Vec<SocketAddr>,
    },
    /// Join Kad from a nodes.dat, keep a routing table, run keyword and source searches.
    Kad {
        /// The nodes.dat to start from (default: DIR/nodes.dat).
        #[arg(long)]
        nodes: Option<PathBuf>,
        /// Where to keep nodes.dat and preferencesKad.dat between runs.
        #[arg(long, default_value = "remule-kad")]
        dir: PathBuf,
        /// The UDP port to use.
        #[arg(long, default_value_t = 4672)]
        port: u16,
        /// Also bootstrap from this node (IP:PORT).
        #[arg(long)]
        bootstrap: Vec<std::net::SocketAddrV4>,
        /// Search for these words (the first word of 3+ letters, or a longer one, is the keyword).
        #[arg(long = "search")]
        searches: Vec<String>,
        /// Look for sources of a file: HASH:SIZE.
        #[arg(long = "source", value_parser = kad::parse_source)]
        sources: Vec<(ed2k_types::Md4Hash, u64)>,
        /// Seconds to stay up (default: until the searches are done).
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Seconds between status lines.
        #[arg(long, default_value_t = 30)]
        status_every: u64,
        /// Seconds after connecting before searching.
        #[arg(long, default_value_t = 20)]
        warmup: u64,
        /// Print at most this many results per search.
        #[arg(long, default_value_t = 40)]
        limit: usize,
        /// Also print each result's ed2k link.
        #[arg(short, long)]
        verbose: bool,
        /// The UDP port is reachable from outside: store what others publish.
        #[arg(long)]
        reachable: bool,
        /// Take contacts on LAN addresses (aMule's FilterLanIPs off).
        #[arg(long)]
        allow_lan: bool,
    },
    /// Download files from ed2k links, with sources from servers and Kad. Downloads
    /// already in the temp directory (remule's or aMule's) are resumed.
    Download {
        /// ed2k://|file|NAME|SIZE|HASH|/ links, or .emulecollection files standing
        /// for the links in them (none: just resume the temp directory).
        links: Vec<String>,
        /// Where the .part / .part.met files are (aMule's Temp directory works too).
        #[arg(long, default_value = "remule-temp")]
        temp: PathBuf,
        /// Where finished files go.
        #[arg(long, default_value = "remule-incoming")]
        incoming: PathBuf,
        /// An eD2k server to ask for sources (the first that logs in is used).
        #[arg(long = "server", short)]
        servers: Vec<SocketAddr>,
        /// Connect to the server obfuscated.
        #[arg(long)]
        obfuscate: bool,
        /// Also find sources on Kad, keeping its state in this directory.
        #[arg(long)]
        kad: Option<PathBuf>,
        /// The nodes.dat to join Kad from (default: the --kad directory's).
        #[arg(long)]
        nodes: Option<PathBuf>,
        /// Also bootstrap Kad from this node (IP:PORT).
        #[arg(long)]
        kad_bootstrap: Vec<std::net::SocketAddrV4>,
        /// Seconds after Kad connects before the first source searches.
        #[arg(long, default_value_t = 20)]
        kad_warmup: u64,
        /// TCP port: told to peers and servers, and listened on for callbacks.
        #[arg(long, default_value_t = 4662)]
        port: u16,
        /// Kad's UDP port.
        #[arg(long, default_value_t = 4672)]
        udp_port: u16,
        #[arg(long, default_value = "remule")]
        nick: String,
        /// Seconds to run (default: until every file is complete).
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Seconds between progress lines.
        #[arg(long, default_value_t = 30)]
        status_every: u64,
        /// Peer connections at once.
        #[arg(long, default_value_t = 50)]
        max_connections: usize,
        /// Download limit in KiB/s (0: none).
        #[arg(long, default_value_t = 0)]
        max_download: u32,
        /// Upload limit in KiB/s (0: none).
        #[arg(long, default_value_t = 0)]
        max_upload: u32,
        /// Share this directory (repeat for more); finished downloads are shared too,
        /// and the client keeps running for others to download.
        #[arg(long)]
        share: Vec<PathBuf>,
        /// Where known.met, known2_64.met and clients.met are kept.
        #[arg(long, default_value = "remule-config")]
        config: PathBuf,
        /// Others can connect to the TCP port: publish sources on Kad from
        /// the start (otherwise once a HighID or the Kad firewall check says so).
        #[arg(long)]
        reachable: bool,
        /// Take sources on LAN and loopback addresses.
        #[arg(long)]
        allow_lan: bool,
        /// A NAT-T dial tries uTP first, then QUIC (aMule's
        /// NatTPreferredTransport 1; QUIC first by default).
        #[arg(long)]
        natt_utp_first: bool,
        /// Log debug lines too (aMule's VerboseDebug).
        #[arg(long)]
        debug_log: bool,
        /// Seconds before asking a source again (aMule's SourceReaskMinutes,
        /// 15 minutes); a queued source is asked over UDP 20 s before.
        /// Peers ban a client that asks within about 10 minutes.
        #[arg(long, default_value_t = 900)]
        reask: u64,
        /// Let everybody browse our shared files ("View Files"); by
        /// default nobody may.
        #[arg(long)]
        show_shares: bool,
        /// Connect through this proxy: socks5://host:port, or with a user
        /// name and password socks5://user:password@host:port; socks4://,
        /// socks4a:// and http:// alike. Through SOCKS5 the UDP
        /// datagrams (reasks, Kad, server UDP) go by its relay too.
        #[arg(long, value_parser = parse_proxy)]
        proxy: Option<Box<remule_net::proxy::Proxy>>,
    },
    /// Share directories as aMule does: hash new files into known.met and
    /// known2_64.met, and list the shared files.
    Share {
        /// The directories to share (not recursive, as in aMule).
        #[arg(required = true)]
        dirs: Vec<PathBuf>,
        /// The config directory with known.met (aMule's works, with aMule closed).
        #[arg(long, default_value = "remule-config")]
        config: PathBuf,
        /// A directory never to share (aMule's Temp, say).
        #[arg(long)]
        reserved: Vec<PathBuf>,
        /// Share files whose names start with a dot.
        #[arg(long)]
        hidden: bool,
        /// Print each file's ed2k link.
        #[arg(long)]
        links: bool,
    },
    /// Bring another client's downloads (aMule, eMule, eDonkey) into a temp
    /// folder, as aMule's part file importer does.
    Import {
        /// The folder holding the other client's .part.met files.
        from: PathBuf,
        /// Only list what is there.
        #[arg(long)]
        list: bool,
        /// The temp folder to bring them into (remuled's or aMule's Temp).
        #[arg(long)]
        temp: Option<PathBuf>,
        /// Move them, removing what is left of each where it was.
        #[arg(long)]
        remove_source: bool,
        /// Add them paused, to be resumed by hand.
        #[arg(long)]
        paused: bool,
        /// The folder is MLDonkey's (usually ~/.mldonkey): its files.ini's
        /// eD2k downloads are imported, as aMule's mldonkey_importer does
        #[arg(long)]
        mldonkey: bool,
        /// Put them in this download category (its number; 0, the default,
        /// keeps each one's own).
        #[arg(long, default_value_t = 0)]
        category: u32,
    },
    /// Hand links to the client running on a config directory, remuled or
    /// aMule, as aMule's ed2k tool does (through its ED2KLinks file).
    Ed2k {
        /// ed2k:// file, server and serverlist links, and magnet links.
        links: Vec<String>,
        /// Queue every link of this eMule collection (repeatable).
        #[arg(short = 'e', long = "emulecollection", value_name = "FILE")]
        collections: Vec<PathBuf>,
        /// Only print the links of this eMule collection (repeatable).
        #[arg(short, long, value_name = "FILE")]
        list: Vec<PathBuf>,
        /// Into this category (its number).
        #[arg(short = 't', long, default_value_t = 0)]
        category: u32,
        /// The client's config directory (default: ~/.aMule).
        #[arg(short, long = "config-dir")]
        config: Option<PathBuf>,
    },
    /// List a peer's shared files ("View Files"), folder by folder when it
    /// shares by folder.
    Browse {
        /// The peer, IP:PORT (its TCP port).
        peer: std::net::SocketAddrV4,
        /// Its user hash (32 hex digits): the connection is obfuscated for it.
        #[arg(long)]
        user: Option<ed2k_types::Md4Hash>,
        /// The config directory: our user hash (made if missing).
        #[arg(long, default_value = "remule-config")]
        config: PathBuf,
        /// Seconds to wait for the whole list.
        #[arg(long, default_value_t = 60)]
        wait: u64,
        /// Print each file's ed2k link.
        #[arg(long)]
        links: bool,
    },
    /// Ping an eD2k server over UDP (its TCP port + 4) for its user and file counts.
    /// Decode aMule files by their names and print what they hold, as
    /// aMule's fileview does
    View {
        /// The files (known.met, server.met, *.part.met, nodes.dat,
        /// preferencesKad.dat, key_index.dat, statistics.dat...)
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Tell the address each eD2k ID stands for (a LowID, or the IP), as
    /// aMule's id2ip script does
    Id2ip {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Write a nodes.dat from contacts given as hash:ip:TCPport:UDPport:
    /// type, as aMule's kadnodescreate.pl does (type: the Kad version)
    NodesCreate {
        #[arg(required = true, value_name = "hash:ip:TCPport:UDPport:type")]
        contacts: Vec<String>,
        /// Where to write it
        #[arg(short, long, default_value = "nodes.dat")]
        output: PathBuf,
    },
    /// Print the statistics of the online signature (amulesig.dat), as
    /// aMule's cas does
    Cas {
        /// The config directory holding amulesig.dat (default: ~/.aMule)
        #[arg(short = 'c', long = "config-dir")]
        config_dir: Option<PathBuf>,
        /// Write an HTML page with the stats instead (to this file, or
        /// into this folder when it ends in a separator; default: the
        /// config directory), with casrc's template if it names one
        #[arg(short = 'p', long = "html", visible_short_alias = 'H', value_name = "path", num_args = 0..=1, default_missing_value = "")]
        html: Option<String>,
        /// Write the online signature picture instead (to this file, or
        /// into this folder when it ends in a separator; default: the
        /// config directory), as casrc says: font, source image, lines
        #[arg(short = 'o', long = "picture", visible_short_alias = 'P', value_name = "path", num_args = 0..=1, default_missing_value = "")]
        picture: Option<String>,
    },
    Ping {
        /// The server, IP:PORT (its TCP port).
        server: SocketAddr,
        /// Seconds to wait for the answer.
        #[arg(long, default_value_t = 5)]
        wait: u64,
        /// The obfuscated ping (to the TCP port + 12, answered with the
        /// challenge as the key).
        #[arg(long)]
        obfuscated: bool,
    },
}

fn run_async(f: impl std::future::Future<Output = Result<(), String>>) -> ExitCode {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("remule: {e}");
            return ExitCode::from(2);
        }
    };
    let code = match rt.block_on(f) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("remule: {e}");
            ExitCode::from(1)
        }
    };
    // Background hashing is told to stop; a file still being hashed is
    // not waited for to the end.
    rt.shutdown_timeout(Duration::from_secs(5));
    code
}

fn hash_files(files: &[PathBuf], verbose: bool, part_hashes: bool) -> ExitCode {
    let mut failed = false;
    for path in files {
        let start = std::time::Instant::now();
        let result = std::fs::File::open(path)
            .and_then(|f| ed2k_hash::hash_reader(std::io::BufReader::new(f)));
        let h = match result {
            Ok(h) => h,
            Err(e) => {
                eprintln!("remule: {}: {e}", path.display());
                failed = true;
                continue;
            }
        };
        let secs = start.elapsed().as_secs_f64();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if part_hashes {
            println!("{}", h.ed2k_link_with_parts(&name));
        } else {
            println!("{}", h.ed2k_link(&name));
        }
        println!("  size {}  ed2k {}", h.size, h.ed2k);
        if let Some(root) = h.aich_root {
            println!("  AICH {root} ({} blocks)", h.aich_blocks.len());
        }
        if secs > 0.0 && h.size > 0 {
            println!(
                "  hashed in {:.2}s, {:.1} MB/s",
                secs,
                h.size as f64 / secs / 1e6
            );
        }
        if verbose {
            for (i, p) in h.part_hashes.iter().enumerate() {
                println!("  part {i:>4}  {p}");
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn default_config_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".aMule"))
}

fn main() -> ExitCode {
    // The client and Kad log through `tracing`: print their lines as the
    // tool always has, bare on stdout.
    let cli = Cli::parse();
    // `download --debug-log`: debug lines too (the uTP library's with them).
    let debug = matches!(
        &cli.command,
        Command::Download {
            debug_log: true,
            ..
        }
    );
    tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_level(false)
        .with_writer(std::io::stdout)
        .with_max_level(if debug {
            tracing_subscriber::filter::LevelFilter::DEBUG
        } else {
            tracing_subscriber::filter::LevelFilter::INFO
        })
        .init();
    match cli.command {
        Command::Hash {
            files,
            verbose,
            part_hashes,
        } => hash_files(&files, verbose, part_hashes),
        Command::Search {
            query,
            server,
            obfuscate,
            file_type,
            min_size,
            max_size,
            ext,
            more,
            limit,
            nick,
            port,
            verbose,
            global,
        } => run_async(server::search(server::SearchArgs {
            server,
            query,
            obfuscate,
            nick,
            port,
            file_type,
            min_size,
            max_size,
            extension: ext,
            more,
            limit,
            verbose,
            global,
        })),
        Command::Kad {
            nodes,
            dir,
            port,
            bootstrap,
            searches,
            sources,
            duration,
            status_every,
            warmup,
            limit,
            verbose,
            reachable,
            allow_lan,
        } => run_async(kad::run(kad::KadArgs {
            nodes,
            dir,
            port,
            bootstrap,
            searches,
            sources,
            duration,
            status_every: status_every.max(1),
            warmup,
            limit,
            verbose,
            reachable,
            allow_lan,
        })),
        Command::Download {
            links,
            temp,
            incoming,
            servers,
            obfuscate,
            kad,
            nodes,
            kad_bootstrap,
            kad_warmup,
            port,
            udp_port,
            nick,
            duration,
            status_every,
            max_connections,
            max_download,
            max_upload,
            share,
            config,
            reachable,
            allow_lan,
            natt_utp_first,
            debug_log,
            reask,
            show_shares,
            proxy,
        } => run_async(download::run(download::DownloadArgs {
            links,
            temp,
            incoming,
            servers,
            obfuscate_server: obfuscate,
            kad,
            kad_nodes: nodes,
            kad_bootstrap,
            kad_warmup,
            tcp_port: port,
            udp_port,
            nick,
            duration,
            status_every: status_every.max(1),
            max_connections,
            max_download,
            max_upload,
            share,
            config,
            reachable,
            allow_lan,
            natt_utp_first,
            debug_log,
            reask,
            show_shares,
            proxy,
        })),
        Command::Import {
            from,
            list,
            temp,
            remove_source,
            paused,
            category,
            mldonkey,
        } => {
            if mldonkey {
                let Some(temp) = temp else {
                    eprintln!(
                        "remule: You must specify the aMule temp folder for output (--temp)."
                    );
                    return ExitCode::from(2);
                };
                return match remule_cli::mldonkey::import(&from, &temp) {
                    Ok(said) => {
                        said.iter().for_each(|l| println!("{l}"));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("remule: {e}");
                        ExitCode::from(1)
                    }
                };
            }
            match import::run(import::ImportArgs {
                from,
                list,
                temp,
                remove_source,
                paused,
                category,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("remule: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Share {
            dirs,
            config,
            reserved,
            hidden,
            links,
        } => match share::run(share::ShareArgs {
            config,
            dirs,
            reserved,
            hidden,
            links,
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("remule: {e}");
                ExitCode::from(1)
            }
        },
        Command::NodesCreate { contacts, output } => {
            println!("Creating {}...", output.display());
            println!("\tContacts: {}", contacts.len());
            let mut parsed = Vec::new();
            for (i, s) in contacts.iter().enumerate() {
                match remule_cli::scripts::parse_contact(s) {
                    Ok(c) => {
                        println!("\t\tAdding Contact {}:", i + 1);
                        println!("\t\t\tHash    : {}", c.id);
                        println!("\t\t\tIP      : {}", c.ip);
                        println!("\t\t\tTCPPort : {}", c.tcp_port);
                        println!("\t\t\tUDPPort : {}", c.udp_port);
                        println!("\t\t\tType    : {}", c.version);
                        parsed.push(c);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                }
            }
            match std::fs::write(&output, remule_cli::scripts::nodes_dat(parsed)) {
                Ok(()) => {
                    println!("Closing {}", output.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("remule: {}: {e}", output.display());
                    ExitCode::from(1)
                }
            }
        }
        Command::Id2ip { ids } => {
            ids.iter()
                .for_each(|i| println!("{}", remule_cli::scripts::id2ip(i)));
            ExitCode::SUCCESS
        }
        Command::View { files } => {
            if remule_cli::view::run(&files) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Command::Cas {
            config_dir,
            html,
            picture,
        } => {
            let Some(dir) = config_dir.or_else(default_config_dir) else {
                eprintln!("Unable to get aMule settings path");
                return ExitCode::from(1);
            };
            if let Some(out) = picture {
                let out = (!out.is_empty()).then_some(out.as_str());
                return match remule_cli::cas::write_picture(&dir, out) {
                    Ok(said) => {
                        println!("{said}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{}", e.message);
                        ExitCode::from(e.status)
                    }
                };
            }
            if let Some(out) = html {
                let out = (!out.is_empty()).then_some(out.as_str());
                return match remule_cli::cas::write_page(&dir, out) {
                    Ok(_) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("{}", e.message);
                        ExitCode::from(e.status)
                    }
                };
            }
            match remule_cli::cas::run(&dir) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}", e.message);
                    ExitCode::from(e.status)
                }
            }
        }
        Command::Ping {
            server,
            wait,
            obfuscated,
        } => run_async(server::ping(server, Duration::from_secs(wait), obfuscated)),
        Command::Ed2k {
            links,
            collections,
            list,
            category,
            config,
        } => {
            let Some(config) = config.or_else(default_config_dir) else {
                eprintln!("remule: no config directory given and no home directory found");
                return ExitCode::from(2);
            };
            match ed2k::run(ed2k::Ed2kArgs {
                links,
                collections,
                list,
                category,
                config,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Browse {
            peer,
            user,
            config,
            wait,
            links,
        } => run_async(async move {
            remule_cli::browse::run(peer, user, &config, Duration::from_secs(wait), links).await
        }),
        Command::Inspect {
            dir,
            verbose,
            temp_dir,
            write,
        } => {
            let Some(dir) = dir.or_else(default_config_dir) else {
                eprintln!("remule: no config directory given and no home directory found");
                return ExitCode::from(2);
            };
            let opts = inspect::Options {
                verbose,
                temp_dir,
                write_to: write,
            };
            let reports = match inspect::inspect(&dir, &opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("remule: {e}");
                    return ExitCode::from(2);
                }
            };
            if reports.is_empty() {
                println!("{}: no aMule files found", dir.display());
                return ExitCode::from(1);
            }
            let (mut same, mut differ, mut failed) = (0, 0, 0);
            for r in &reports {
                let mark = match &r.outcome {
                    Outcome::Identical => {
                        same += 1;
                        "ok  "
                    }
                    Outcome::Differs(_) => {
                        differ += 1;
                        "diff"
                    }
                    Outcome::Failed(_) => {
                        failed += 1;
                        "FAIL"
                    }
                };
                println!("[{mark}] {:<24} {}", r.name, r.summary);
                match &r.outcome {
                    Outcome::Differs(why) => println!("       {why}"),
                    Outcome::Failed(e) => println!("       {e}"),
                    Outcome::Identical => {}
                }
                for d in &r.details {
                    println!("       {d}");
                }
            }
            println!(
                "{} files: {same} identical, {differ} different, {failed} unreadable",
                reports.len()
            );
            if failed > 0 || differ > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

/// `--proxy`, boxed: it is the largest of the commands' arguments.
fn parse_proxy(url: &str) -> Result<Box<remule_net::proxy::Proxy>, String> {
    url.parse().map(Box::new)
}
