// SPDX-License-Identifier: GPL-2.0-or-later
//! The preferences over external connections (`CEC_Prefs_Packet`,
//! ECSpecialMuleTags.cpp; the `EC_OP_SET_PREFERENCES` case of
//! ExternalConn.cpp; the keys and defaults of Preferences.cpp).
//!
//! One table names every preference a client can read: its page, its EC tag,
//! how it is encoded (a flag present when on, or a value), the `amule.conf`
//! key and default it is kept under, and whether a client may change it.
//! `EC_OP_GET_PREFERENCES` is answered from it, page by page, as aMule
//! answers; `EC_OP_SET_PREFERENCES` changes what it carries and writes it to
//! `amule.conf`, with aMule's rules: a TCP port past 65532 falls back to
//! 4662, a low upload limit caps the download limit (`CheckUlDlRatio`), a
//! new P2P port must be free, and the incoming and temp folders may only move
//! inside the roots of `allowed-remote-dirs.dat`. Daemon-local settings (the
//! online signature folder, following symlinks) are shown but not changed,
//! and the EC listener's are read-only.
//!
//! What a change does to the running daemon: the nick, the speed limits,
//! the incoming and category folders, the switches (new downloads paused,
//! servers added from servers and clients, reconnecting, static servers
//! only, the score system), the queues' tuning, the reverification days,
//! UPnP, the proxy, the IP filter's settings, the networks switched on or
//! off and the P2P ports (moved as `RebindP2PSockets` moves them, the bind
//! address unchanged) take effect at once (each sent to the client as a
//! `Control`); everything is saved, and what is read only at start takes
//! effect at the next one.
//! A few are kept for aMule's sake only, as aMule itself keeps them
//! (`ManualHighPrio`, which aMule stores and never applies).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use remule_ec::codes::*;
use remule_ec::{Packet, Tag};
use tracing::{info, warn};

/// How a preference travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enc {
    /// An empty tag present when on; set by value at `EC_DETAIL_FULL`.
    Flag,
    /// A number, booleans as 0 and 1.
    Int,
    Str,
}

/// How the value in `amule.conf` relates to the one EC carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conv {
    Plain,
    /// A flag stored as its opposite (`UDPEnable` for `CONN_UDP_DISABLE`).
    Invert,
    /// EC carries the stored value times this (minutes as milliseconds,
    /// `FileBufferSizePref` in 15000-byte steps).
    Scale(u64),
    /// `GeoIPSource`: stored by name, carried as its number.
    GeoipSource,
    /// `LogLevel`: stored by name (`debug`, `info`, `warn`, `error`),
    /// carried as its number, 0 to 3.
    LogLevel,
}

/// Who may change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Rw,
    /// Told, never changed over EC.
    Ro,
    /// Daemon-local: told, a change ignored (aMule's `Apply` ignores it).
    Local,
    /// Set, never told (a password).
    WriteOnly,
}

#[derive(Clone, Copy, Debug)]
enum Def {
    I(u64),
    S(&'static str),
}

/// One preference.
#[derive(Clone, Copy, Debug)]
struct Row {
    page: u16,
    tag: u16,
    enc: Enc,
    /// The `amule.conf` key; empty for a value the daemon supplies.
    key: &'static str,
    def: Def,
    conv: Conv,
    access: Access,
}

const fn row(page: u16, tag: u16, enc: Enc, key: &'static str, def: Def, access: Access) -> Row {
    Row {
        page,
        tag,
        enc,
        key,
        def,
        conv: Conv::Plain,
        access,
    }
}

const fn conv(mut r: Row, c: Conv) -> Row {
    r.conv = c;
    r
}

use Access::{Local, Ro, Rw, WriteOnly};
use Def::{I, S};
use Enc::{Flag, Int, Str};

const GENERAL: u16 = EC_TAG_PREFS_GENERAL;
const CONN: u16 = EC_TAG_PREFS_CONNECTIONS;
const MSG: u16 = EC_TAG_PREFS_MESSAGEFILTER;
const REMOTE: u16 = EC_TAG_PREFS_REMOTECTRL;
const OSIG: u16 = EC_TAG_PREFS_ONLINESIG;
/// Where the web server's guest password is kept: no EC tag of its own (it
/// travels as the guest tag's `EC_TAG_PASSWD_HASH`).
const WEB_LOW_PASSWORD: u16 = 0xFFF0;
const SERVERS: u16 = EC_TAG_PREFS_SERVERS;
const FILES: u16 = EC_TAG_PREFS_FILES;
const DIRS: u16 = EC_TAG_PREFS_DIRECTORIES;
const SECURITY: u16 = EC_TAG_PREFS_SECURITY;
const TWEAKS: u16 = EC_TAG_PREFS_CORETWEAKS;
const KAD: u16 = EC_TAG_PREFS_KADEMLIA;
const GEOIP: u16 = EC_TAG_PREFS_IP2COUNTRY;

/// `DEFAULT_TCP_PORT`.
pub const DEFAULT_TCP_PORT: u16 = 4662;

/// Every preference, page by page in `CEC_Prefs_Packet`'s order, each page
/// in the order aMule adds its tags.
const ROWS: &[Row] = &[
    // General.
    row(
        GENERAL,
        EC_TAG_USER_NICK,
        Str,
        "/eMule/Nick",
        S("https://amule-org.github.io"),
        Rw,
    ),
    row(
        GENERAL,
        EC_TAG_USER_HOST,
        Str,
        "/eMule/YourHostname",
        S(""),
        Rw,
    ),
    row(
        GENERAL,
        EC_TAG_GENERAL_CHECK_NEW_VERSION,
        Int,
        "/eMule/NewVersionCheck",
        I(1),
        Rw,
    ),
    // Built in: the version check and UPnP.
    row(
        GENERAL,
        EC_TAG_GENERAL_VERSION_CHECK_AVAILABLE,
        Int,
        "",
        I(1),
        Ro,
    ),
    row(GENERAL, EC_TAG_GENERAL_UPNP_AVAILABLE, Int, "", I(1), Ro),
    row(GENERAL, EC_TAG_GENERAL_PCP_AVAILABLE, Int, "", I(1), Ro),
    // `ECNatTCapabilities::AddCapabilityTags`: always both, so a client
    // tells a core without a transport from one predating the tags; remuled
    // has both.
    row(
        GENERAL,
        EC_TAG_GENERAL_NATT_UTP_AVAILABLE,
        Int,
        "",
        I(1),
        Ro,
    ),
    row(
        GENERAL,
        EC_TAG_GENERAL_NATT_QUIC_AVAILABLE,
        Int,
        "",
        I(1),
        Ro,
    ),
    // Connections.
    row(
        CONN,
        EC_TAG_CONN_UL_CAP,
        Int,
        "/eMule/UploadCapacity",
        I(2500),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_DL_CAP,
        Int,
        "/eMule/DownloadCapacity",
        I(12500),
        Rw,
    ),
    row(CONN, EC_TAG_CONN_MAX_UL, Int, "/eMule/MaxUpload", I(0), Rw),
    row(
        CONN,
        EC_TAG_CONN_MAX_DL,
        Int,
        "/eMule/MaxDownload",
        I(0),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_SLOT_ALLOCATION,
        Int,
        "/eMule/SlotAllocation",
        I(10),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_EXTRA_UPLOAD_SLOTS,
        Flag,
        "/eMule/ExtraUploadSlots",
        I(0),
        Rw,
    ),
    row(CONN, EC_TAG_CONN_TCP_PORT, Int, "/eMule/Port", I(4662), Rw),
    row(
        CONN,
        EC_TAG_CONN_UDP_PORT,
        Int,
        "/eMule/UDPPort",
        I(4672),
        Rw,
    ),
    conv(
        row(
            CONN,
            EC_TAG_CONN_UDP_DISABLE,
            Flag,
            "/eMule/UDPEnable",
            I(1),
            Rw,
        ),
        Conv::Invert,
    ),
    row(
        CONN,
        EC_TAG_CONN_MAX_FILE_SOURCES,
        Int,
        "/eMule/MaxSourcesPerFile",
        I(300),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_MAX_CONN,
        Int,
        "/eMule/MaxConnections",
        I(500),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_AUTOCONNECT,
        Flag,
        "/eMule/Autoconnect",
        I(1),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_RECONNECT,
        Flag,
        "/eMule/Reconnect",
        I(1),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_NETWORK_ED2K,
        Flag,
        "/eMule/ConnectToED2K",
        I(1),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_NETWORK_KADEMLIA,
        Flag,
        "/eMule/ConnectToKad",
        I(1),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_BIND_ADDRESS,
        Str,
        "/eMule/Address",
        S(""),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_BIND_INTERFACE,
        Str,
        "/eMule/NetworkInterface",
        S(""),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_PROXY_ENABLE,
        Int,
        "/Proxy/ProxyEnableProxy",
        I(0),
        Rw,
    ),
    row(CONN, EC_TAG_PROXY_TYPE, Int, "/Proxy/ProxyType", I(0), Rw),
    row(CONN, EC_TAG_PROXY_HOST, Str, "/Proxy/ProxyName", S(""), Rw),
    row(
        CONN,
        EC_TAG_PROXY_PORT,
        Int,
        "/Proxy/ProxyPort",
        I(1080),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_PROXY_AUTH,
        Int,
        "/Proxy/ProxyEnablePassword",
        I(0),
        Rw,
    ),
    row(CONN, EC_TAG_PROXY_USER, Str, "/Proxy/ProxyUser", S(""), Rw),
    row(
        CONN,
        EC_TAG_PROXY_PASSWORD,
        Str,
        "/Proxy/ProxyPassword",
        S(""),
        WriteOnly,
    ),
    row(
        CONN,
        EC_TAG_CONN_UPNP_ENABLED,
        Int,
        "/eMule/UPnPEnabled",
        I(0),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_UPNP_TCP_PORT,
        Int,
        "/eMule/UPnPTCPPort",
        I(50000),
        Rw,
    ),
    // IPv6 (aMule-org's docs/IPv6.md): the address families the listener
    // and the client UDP socket take (0 IPv4 only, 1 both; at the next
    // start), and when our IPv6 is told to peers (0 when verified, 1
    // always, 2 never). The boolean is what a client predating the mode
    // can say: on at Always.
    row(
        CONN,
        EC_TAG_CONN_ADDRESS_FAMILIES,
        Int,
        "/eMule/AddressFamilies",
        I(1),
        Rw,
    ),
    row(CONN, EC_TAG_CONN_ADVERTISE_IPV6, Int, "", I(0), Rw),
    row(
        CONN,
        EC_TAG_CONN_ADVERTISE_IPV6_MODE,
        Int,
        "/eMule/AdvertiseIPv6Mode",
        I(0),
        Rw,
    ),
    row(
        CONN,
        EC_TAG_CONN_NATT_PREFERRED_TRANSPORT,
        Int,
        "/eMule/NatTPreferredTransport",
        I(0),
        Rw,
    ),
    // Message filter.
    row(
        MSG,
        EC_TAG_MSGFILTER_ENABLED,
        Flag,
        "/eMule/FilterMessages",
        I(1),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_ALL,
        Flag,
        "/eMule/FilterAllMessages",
        I(0),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_FRIENDS,
        Flag,
        "/eMule/MessagesFromFriendsOnly",
        I(0),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_SECURE,
        Flag,
        "/eMule/MessageFromValidSourcesOnly",
        I(1),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_BY_KEYWORD,
        Flag,
        "/eMule/FilterWordMessages",
        I(0),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_KEYWORDS,
        Str,
        "/eMule/MessageFilter",
        S(""),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_SHOW_IN_LOG,
        Flag,
        "/eMule/ShowMessagesInLog",
        I(1),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_FILTER_COMMENTS,
        Flag,
        "/eMule/FilterComments",
        I(0),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_COMMENT_KEYWORDS,
        Str,
        "/eMule/CommentFilter",
        S(""),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_ADVANCED,
        Int,
        "/eMule/AdvancedSpamFilter",
        I(1),
        Rw,
    ),
    row(
        MSG,
        EC_TAG_MSGFILTER_CAPTCHA,
        Int,
        "/eMule/MessageUseCaptchas",
        I(1),
        Rw,
    ),
    // Remote controls: the web server's and amuleapi's settings, then the
    // EC listener, read-only (it takes them only at a restart).
    row(
        REMOTE,
        EC_TAG_WEBSERVER_PORT,
        Int,
        "/WebServer/Port",
        I(4711),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_WEBSERVER_AUTORUN,
        Flag,
        "/WebServer/Enabled",
        I(0),
        Rw,
    ),
    // The web server's passwords: MD5s in hex, as `Cfg_Str_Encrypted`
    // keeps them; sent and told as `EC_TAG_PASSWD_HASH` (see `page`).
    row(
        REMOTE,
        EC_TAG_PASSWD_HASH,
        Str,
        "/WebServer/Password",
        S(""),
        WriteOnly,
    ),
    row(
        REMOTE,
        EC_TAG_WEBSERVER_GUEST,
        Flag,
        "/WebServer/UseLowRightsUser",
        I(0),
        Rw,
    ),
    row(
        REMOTE,
        WEB_LOW_PASSWORD,
        Str,
        "/WebServer/PasswordLow",
        S(""),
        WriteOnly,
    ),
    row(
        REMOTE,
        EC_TAG_WEBSERVER_USEGZIP,
        Flag,
        "/WebServer/UseGzip",
        I(1),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_WEBSERVER_REFRESH,
        Int,
        "/WebServer/PageRefreshTime",
        I(120),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_WEBSERVER_TEMPLATE,
        Str,
        "/WebServer/Template",
        S(""),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_AMULEAPI_PORT,
        Int,
        "/AmuleApi/HttpPort",
        I(4713),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_AMULEAPI_AUTORUN,
        Flag,
        "/AmuleApi/Enabled",
        I(0),
        Rw,
    ),
    row(
        REMOTE,
        EC_TAG_AMULEAPI_BIND,
        Str,
        "/AmuleApi/BindAddress",
        S("127.0.0.1"),
        Rw,
    ),
    row(REMOTE, EC_TAG_EXTERNALCONN_ENABLED, Int, "", I(1), Ro),
    row(
        REMOTE,
        EC_TAG_EXTERNALCONN_ADDRESS,
        Str,
        "/ExternalConnect/ECAddress",
        S("127.0.0.1"),
        Ro,
    ),
    row(
        REMOTE,
        EC_TAG_EXTERNALCONN_INTERFACE,
        Str,
        "/ExternalConnect/ECNetworkInterface",
        S(""),
        Ro,
    ),
    row(
        REMOTE,
        EC_TAG_EXTERNALCONN_PORT,
        Int,
        "/ExternalConnect/ECPort",
        I(4712),
        Ro,
    ),
    row(
        REMOTE,
        EC_TAG_EXTERNALCONN_UPNP,
        Int,
        "/ExternalConnect/UPnPECEnabled",
        I(0),
        Ro,
    ),
    row(
        REMOTE,
        EC_TAG_EXTERNALCONN_REQUIRE_ENCRYPTION,
        Int,
        "",
        I(1),
        Ro,
    ),
    row(REMOTE, EC_TAG_EXTERNALCONN_PASSWD_SET, Int, "", I(1), Ro),
    // Online signature.
    row(
        OSIG,
        EC_TAG_ONLINESIG_ENABLED,
        Flag,
        "/eMule/OnlineSignature",
        I(0),
        Rw,
    ),
    row(
        OSIG,
        EC_TAG_ONLINESIG_DIRECTORY,
        Str,
        "/eMule/OSDirectory",
        S(""),
        Local,
    ),
    row(
        OSIG,
        EC_TAG_ONLINESIG_UPDATE,
        Int,
        "/eMule/OnlineSignatureUpdate",
        I(5),
        Rw,
    ),
    // Servers (the URL list is `addresses.dat`, told apart).
    row(
        SERVERS,
        EC_TAG_SERVERS_REMOVE_DEAD,
        Flag,
        "/eMule/RemoveDeadServer",
        I(1),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_DEAD_SERVER_RETRIES,
        Int,
        "/eMule/DeadServerRetry",
        I(3),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_AUTO_UPDATE,
        Flag,
        "/eMule/Serverlist",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_ADD_FROM_SERVER,
        Flag,
        "/eMule/AddServerListFromServer",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_ADD_FROM_CLIENT,
        Flag,
        "/eMule/AddServerListFromClient",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_USE_SCORE_SYSTEM,
        Flag,
        "/eMule/Scoresystem",
        I(1),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_SMART_ID_CHECK,
        Flag,
        "/eMule/SmartIdCheck",
        I(1),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_SAFE_SERVER_CONNECT,
        Flag,
        "/eMule/SafeServerConnect",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_AUTOCONN_STATIC_ONLY,
        Flag,
        "/eMule/AutoConnectStaticOnly",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_MANUAL_HIGH_PRIO,
        Flag,
        "/eMule/ManualHighPrio",
        I(0),
        Rw,
    ),
    row(
        SERVERS,
        EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION,
        Int,
        "/eMule/ED2KAcceleratedPublication",
        I(1),
        Rw,
    ),
    // Files. No mmap: its capability tag is left out, so it cannot be set.
    row(
        FILES,
        EC_TAG_FILES_ICH_ENABLED,
        Flag,
        "/eMule/ICH",
        I(1),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_AICH_TRUST,
        Flag,
        "/eMule/AICHTrust",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_NEW_PAUSED,
        Flag,
        "/eMule/AddNewFilesPaused",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_NEW_AUTO_DL_PRIO,
        Flag,
        "/eMule/DAPPref",
        I(1),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_PREVIEW_PRIO,
        Flag,
        "/eMule/PreviewPrio",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_ENDGAME,
        Flag,
        "/eMule/Endgame",
        I(1),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_NEW_AUTO_UL_PRIO,
        Flag,
        "/eMule/UAPPref",
        I(1),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_START_NEXT_PAUSED,
        Flag,
        "/eMule/StartNextFile",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_RESUME_SAME_CAT,
        Flag,
        "/eMule/StartNextFileSameCat",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_SAVE_SOURCES,
        Flag,
        "/ExternalConnect/UseSrcSeeds",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_ALLOC_FULL_SIZE,
        Flag,
        "/eMule/AllocateFullFile",
        I(0),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_CHECK_FREE_SPACE,
        Flag,
        "/eMule/CheckDiskspace",
        I(1),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_MIN_FREE_SPACE,
        Int,
        "/eMule/MinFreeDiskSpace",
        I(500),
        Rw,
    ),
    row(
        FILES,
        EC_TAG_FILES_SHARED_REVERIFY_DAYS,
        Int,
        "/eMule/SharedFileReverifyDays",
        I(0),
        Rw,
    ),
    conv(
        row(
            FILES,
            EC_TAG_FILES_CREATE_NORMAL,
            Flag,
            "/eMule/CreateSparseFiles",
            I(1),
            Rw,
        ),
        Conv::Invert,
    ),
    row(
        FILES,
        EC_TAG_FILES_MEDIA_METADATA_ENABLED,
        Flag,
        "/MediaMetadata/Enabled",
        I(1),
        Rw,
    ),
    // Whether media metadata can be read (set by the daemon: always, by
    // aMule's helper or by remule itself).
    row(
        FILES,
        EC_TAG_FILES_MEDIA_METADATA_AVAILABLE,
        Int,
        "",
        I(0),
        Ro,
    ),
    row(
        FILES,
        EC_TAG_FILES_START_NEXT_ALPHA,
        Flag,
        "/eMule/StartNextFileAlpha",
        I(0),
        Rw,
    ),
    // Directories (the folder lists are told apart).
    row(
        DIRS,
        EC_TAG_DIRECTORIES_INCOMING,
        Str,
        "/eMule/IncomingDir",
        S(""),
        Rw,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_TEMP,
        Str,
        "/eMule/TempDir",
        S(""),
        Rw,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_SHARE_HIDDEN,
        Flag,
        "/eMule/ShareHiddenFiles",
        I(0),
        Rw,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_AUTO_RESCAN,
        Flag,
        "/eMule/AutoRescanSharedDirs",
        I(1),
        Rw,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_FOLLOW_SYMLINKS,
        Flag,
        "/eMule/FollowSymlinksInShares",
        I(1),
        Local,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_EXCLUDE_PATTERNS,
        Str,
        "/eMule/ExcludeSharePatterns",
        S(EXCLUDE_DEFAULT),
        Rw,
    ),
    row(
        DIRS,
        EC_TAG_DIRECTORIES_EXCLUDE_REGEX,
        Int,
        "/eMule/ExcludeSharePatternsUseRegex",
        I(0),
        Rw,
    ),
    // Security.
    row(
        SECURITY,
        EC_TAG_SECURITY_CAN_SEE_SHARES,
        Int,
        "/eMule/SeeShare",
        I(2),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_CLIENTS,
        Flag,
        "/ExternalConnect/IpFilterClients",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_SERVERS,
        Flag,
        "/ExternalConnect/IpFilterServers",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_AUTO_UPDATE,
        Flag,
        "/eMule/IPFilterAutoLoad",
        I(0),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_UPDATE_URL,
        Str,
        "/eMule/IPFilterURL",
        S(crate::config::DEFAULT_IPFILTER_URL),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_LEVEL,
        Int,
        "/eMule/FilterLevel",
        I(127),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_FILTER_LAN,
        Flag,
        "/eMule/FilterLanIPs",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_SECURITY_KAD_NODE_PROTECTION,
        Flag,
        "/eMule/KadNodeProtection",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_SECURITY_USE_SECIDENT,
        Flag,
        "/ExternalConnect/UseSecIdent",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_SECURITY_OBFUSCATION_SUPPORTED,
        Flag,
        "/Obfuscation/IsClientCryptLayerSupported",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_SECURITY_OBFUSCATION_REQUESTED,
        Flag,
        "/Obfuscation/IsCryptLayerRequested",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_SECURITY_OBFUSCATION_REQUIRED,
        Flag,
        "/Obfuscation/IsClientCryptLayerRequired",
        I(0),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_PARANOID,
        Flag,
        "/eMule/ParanoidFiltering",
        I(1),
        Rw,
    ),
    row(
        SECURITY,
        EC_TAG_IPFILTER_SYSTEM,
        Flag,
        "/eMule/IPFilterSystem",
        I(0),
        Rw,
    ),
    // Core tweaks. No debug categories: their tags are left out.
    row(
        TWEAKS,
        EC_TAG_CORETW_MAX_CONN_PER_FIVE,
        Int,
        "/eMule/MaxConnectionsPerFiveSeconds",
        I(50),
        Rw,
    ),
    // `LogLevel` (aMule-org #2819): the lowest severity written; it
    // replaces the verbose switch, which follows it (DEBUG is verbose).
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_LOG_LEVEL,
            Int,
            "/eMule/LogLevel",
            S("info"),
            Rw,
        ),
        Conv::LogLevel,
    ),
    row(TWEAKS, EC_TAG_CORETW_VERBOSE, Flag, "", I(0), Rw),
    row(
        TWEAKS,
        EC_TAG_CORETW_VERBOSE_LOGFILE,
        Int,
        "/eMule/VerboseDebugLogfile",
        I(0),
        Rw,
    ),
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_FILEBUFFER,
            Int,
            "/eMule/FileBufferSizePref",
            I(16),
            Rw,
        ),
        Conv::Scale(15000),
    ),
    row(
        TWEAKS,
        EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB,
        Int,
        "/eMule/WriteBufferLimitMiB",
        I(128),
        Rw,
    ),
    row(
        TWEAKS,
        EC_TAG_CORETW_KAD_MAX_SERVED_BUDDIES,
        Int,
        "/eMule/KadMaxServedBuddies",
        I(8),
        Rw,
    ),
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_UL_QUEUE,
            Int,
            "/eMule/QueueSizePref",
            I(50),
            Rw,
        ),
        Conv::Scale(100),
    ),
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_SRV_KEEPALIVE_TIMEOUT,
            Int,
            "/eMule/ServerKeepAliveTimeout",
            I(0),
            Rw,
        ),
        Conv::Scale(60000),
    ),
    row(
        TWEAKS,
        EC_TAG_CORETW_KAD_MAX_SEARCHES,
        Int,
        "/eMule/KadMaxSourceSearches",
        I(30),
        Rw,
    ),
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_KAD_REASK_MS,
            Int,
            "/eMule/KadSourceReaskMinutes",
            I(30),
            Rw,
        ),
        Conv::Scale(60000),
    ),
    conv(
        row(
            TWEAKS,
            EC_TAG_CORETW_SOURCE_REASK_MS,
            Int,
            "/eMule/SourceReaskMinutes",
            I(15),
            Rw,
        ),
        Conv::Scale(60000),
    ),
    // Kademlia.
    row(
        KAD,
        EC_TAG_KADEMLIA_UPDATE_URL,
        Str,
        "/eMule/KadNodesUrl",
        S("https://upd.emule-security.org/nodes.dat"),
        Rw,
    ),
    row(
        KAD,
        EC_TAG_KADEMLIA_PROTOCOL10,
        Int,
        "/eMule/KadProtocol10",
        I(1),
        Rw,
    ),
    row(
        KAD,
        EC_TAG_KADEMLIA_STRICT_AICH_PUBLISHERS,
        Int,
        "/eMule/KadStrictAichPublishers",
        I(0),
        Rw,
    ),
    // GeoIP: `geoip.mmdb` read and fetched (`crate::geoip`).
    row(GEOIP, EC_TAG_IP2COUNTRY_SUPPORTED, Int, "", I(1), Ro),
    row(
        GEOIP,
        EC_TAG_IP2COUNTRY_ENABLED,
        Int,
        "/eMule/GeoIPEnabled",
        I(1),
        Rw,
    ),
    conv(
        row(
            GEOIP,
            EC_TAG_IP2COUNTRY_SOURCE,
            Int,
            "/eMule/GeoIPSource",
            S("dbip"),
            Rw,
        ),
        Conv::GeoipSource,
    ),
    row(
        GEOIP,
        EC_TAG_IP2COUNTRY_CUSTOM_URL,
        Str,
        "/eMule/GeoIPCustomUrl",
        S(""),
        Rw,
    ),
    row(
        GEOIP,
        EC_TAG_IP2COUNTRY_MAXMIND_LICENSE,
        Str,
        "/eMule/GeoIPMaxMindLicense",
        S(""),
        Rw,
    ),
    row(
        GEOIP,
        EC_TAG_IP2COUNTRY_AUTO_UPDATE,
        Int,
        "/eMule/GeoIPAutoUpdate",
        I(1),
        Rw,
    ),
];

/// `CPath::IsBareFileName`: a name alone, no folder, not `.` or `..`.
pub(crate) fn is_bare_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !(name.len() >= 2 && name.as_bytes()[1] == b':')
}

/// `ShareExclude::kDefaultPatterns`.
const EXCLUDE_DEFAULT: &str = remule_core::share_exclude::DEFAULT_PATTERNS;

/// The pages, as `EC_PREFS_*` selects them, in `CEC_Prefs_Packet`'s order.
const PAGES: &[(u32, u16)] = &[
    (EC_PREFS_GENERAL, GENERAL),
    (EC_PREFS_CONNECTIONS, CONN),
    (EC_PREFS_MESSAGEFILTER, MSG),
    (EC_PREFS_REMOTECONTROLS, REMOTE),
    (EC_PREFS_ONLINESIG, OSIG),
    (EC_PREFS_SERVERS, SERVERS),
    (EC_PREFS_FILES, FILES),
    (EC_PREFS_DIRECTORIES, DIRS),
    (EC_PREFS_SECURITY, SECURITY),
    (EC_PREFS_CORETWEAKS, TWEAKS),
    (EC_PREFS_KADEMLIA, KAD),
    (EC_PREFS_IP2COUNTRY, GEOIP),
];

/// A preference's value: numbers and flags as numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    I(u64),
    S(String),
}

/// What the daemon supplies rather than `amule.conf`.
#[derive(Clone, Debug, Default)]
pub struct Runtime {
    pub user_hash: [u8; 16],
    /// The folders in use, as defaults when `amule.conf` names none.
    pub incoming: String,
    pub temp: String,
    /// The shared folders, the incoming folder not among them.
    pub shared: Vec<String>,
    /// The default connection limit when `amule.conf` names none.
    pub max_connections: u16,
    /// The P2P ports the daemon listens on: free for it to go back to.
    pub listening: (u16, u16),
}

/// The preferences, as the daemon keeps them.
#[derive(Clone, Debug, Default)]
pub struct PrefStore {
    config: PathBuf,
    values: HashMap<u16, Val>,
    user_hash: [u8; 16],
    shared: Vec<String>,
    /// `allowed-remote-dirs.dat`.
    allowed_roots: Vec<String>,
    /// `addresses.dat`: where server lists are fetched from.
    server_urls: Vec<String>,
    /// The P2P ports in use (TCP, UDP).
    listening: (u16, u16),
    /// The download categories, the default one first.
    categories: Vec<Category>,
}

/// A download category (`Category_Struct`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Category {
    pub title: String,
    /// Where its downloads go; empty for the default one.
    pub path: String,
    pub comment: String,
    pub color: u32,
    pub prio: u8,
}

/// `CPreferences::MaxCategories`: the categories there may be, the default
/// one included.
pub const MAX_CATEGORIES: usize = 99;

/// What a category command answers.
#[derive(Debug, PartialEq, Eq)]
pub enum CategoryResult {
    Done,
    /// Applied, but the folder could not be used: the one kept.
    PathKept {
        index: u32,
        path: String,
    },
    /// Nothing changed: why, and the category or the refused folder.
    Refused {
        index: Option<u32>,
        folder: Option<String>,
        message: &'static str,
    },
}

fn rows_of(page: u16) -> impl Iterator<Item = &'static Row> {
    ROWS.iter().filter(move |r| r.page == page)
}

fn find(tag: u16) -> Option<&'static Row> {
    ROWS.iter().find(|r| r.tag == tag)
}

/// `GetGeoIPSource`.
fn geoip_source(name: &str) -> u64 {
    match name {
        "maxmind" => 1,
        "custom" => 2,
        _ => 0,
    }
}

/// `LogLevelFromSetting`: an unknown name is INFO.
fn log_level(name: &str) -> u64 {
    match name.to_ascii_lowercase().as_str() {
        "debug" => LOG_DEBUG,
        "warn" => 2,
        "error" => 3,
        _ => LOG_INFO,
    }
}

/// `LogLevelSettingName`
fn log_level_name(n: u64) -> &'static str {
    match n {
        LOG_DEBUG => "debug",
        2 => "warn",
        3 => "error",
        _ => "info",
    }
}

/// `LogLevel::Debug`, `LogLevel::Info`
pub const LOG_DEBUG: u64 = 0;
pub const LOG_INFO: u64 = 1;

fn geoip_name(n: u64) -> &'static str {
    match n {
        1 => "maxmind",
        2 => "custom",
        _ => "dbip",
    }
}

/// Non-empty lines, trimmed, `#` comments left out.
fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// How the IP filter is applied ([`PrefStore::ip_filter_settings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterSettings {
    /// `IpFilterClients`: peers are filtered.
    pub clients: bool,
    /// `IpFilterServers`: servers are filtered.
    pub servers: bool,
    /// `FilterLevel`: ranges below it are blocked.
    pub level: u32,
}

/// The switches that apply while running ([`PrefStore::switches`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switches {
    /// `/eMule/AddNewFilesPaused`
    pub new_files_paused: bool,
    /// `/eMule/AddServerListFromServer`
    pub add_servers_from_server: bool,
    /// `/eMule/AddServerListFromClient`
    pub add_servers_from_client: bool,
    /// `/eMule/Reconnect`
    pub reconnect: bool,
    /// `/eMule/AutoConnectStaticOnly`
    pub static_only: bool,
    /// `/eMule/Scoresystem`
    pub score: bool,
    /// `/eMule/DeadServerRetry` when `/eMule/RemoveDeadServer` is on.
    pub dead_server_retries: Option<u32>,
    /// `/eMule/ShareHiddenFiles`
    pub share_hidden: bool,
    /// `/eMule/AutoRescanSharedDirs`
    pub auto_rescan: bool,
    /// `/eMule/KadStrictAichPublishers`
    pub kad_strict_aich: bool,
    /// `/eMule/KadNodeProtection`
    pub kad_node_protection: bool,
    /// `/eMule/KadProtocol10`
    pub kad_protocol10: bool,
    /// `/eMule/SmartIdCheck`
    pub smart_id_check: bool,
    /// `/eMule/SafeServerConnect`
    pub safe_connect: bool,
    /// `/eMule/ExcludeSharePatterns` and `ExcludeSharePatternsUseRegex`
    pub share_exclude: remule_core::share_exclude::ShareExclude,
    /// `/eMule/UAPPref`
    pub new_auto_up: bool,
    /// `/MediaMetadata/Enabled`
    pub media_metadata: bool,
    /// `/eMule/DAPPref`
    pub new_auto_down: bool,
    /// `/eMule/AllocateFullFile`
    pub alloc_full: bool,
    /// `/eMule/CreateSparseFiles` (EC carries its opposite).
    pub sparse: bool,
    /// `LogLevel` DEBUG (what `VerboseDebug` meant).
    pub verbose: bool,
    /// `/eMule/LogLevel`: 0 DEBUG, 1 INFO, 2 WARN, 3 ERROR.
    pub log_level: u8,
    /// `/eMule/AdvertiseIPv6Mode`: 0 when verified, 1 always, 2 never.
    pub advertise_ipv6: u8,
    /// `/eMule/NatTPreferredTransport` 1: a NAT-T dial tries uTP first.
    pub natt_utp_first: bool,
    /// `/eMule/VerboseDebugLogfile`
    pub verbose_logfile: bool,
    /// `/Obfuscation/IsClientCryptLayerSupported` and the rest.
    pub obfuscation: remule_core::obfuscation::Obfuscation,
    /// `/eMule/OnlineSignature`, and `OnlineSignatureUpdate` (seconds).
    pub online_sig: bool,
    pub online_sig_every: std::time::Duration,
    /// `/eMule/CheckDiskspace` with `/eMule/MinFreeDiskSpace`, in bytes
    /// (0 when not checked).
    pub min_free_space: u64,
    /// `/eMule/ServerKeepAliveTimeout` (zero: off).
    pub server_keepalive: std::time::Duration,
    /// `/eMule/KadSourceReaskMinutes`
    pub kad_reask: std::time::Duration,
    /// `/eMule/KadMaxSourceSearches`
    pub kad_max_searches: usize,
    /// `/eMule/ED2KAcceleratedPublication`: the pace at once, the asking
    /// from the next login.
    pub accelerated_publication: bool,
    /// `/ExternalConnect/UseSecIdent`
    pub sec_ident: bool,
    /// `IsUDPDisabled` (`/eMule/UDPEnable` off).
    pub udp_disabled: bool,
}

impl PrefStore {
    /// Read from `amule.conf` (`conf`) and the config directory's lists.
    pub fn load(
        config: &Path,
        conf: &ed2k_formats::amule_conf::ConfFile,
        runtime: &Runtime,
    ) -> PrefStore {
        let mut values = HashMap::new();
        for r in ROWS {
            let stored = (!r.key.is_empty()).then(|| conf.get(r.key)).flatten();
            let v = match (r.conv, r.def) {
                (Conv::GeoipSource, S(d)) => Val::I(geoip_source(stored.unwrap_or(d))),
                (Conv::LogLevel, S(d)) => Val::I(match stored {
                    Some(name) => log_level(name),
                    // `VerboseDebug=1` with no `LogLevel` loads as DEBUG.
                    None if conf
                        .get("/eMule/VerboseDebug")
                        .and_then(ed2k_formats::amule_conf::parse_long)
                        .is_some_and(|v| v != 0) =>
                    {
                        LOG_DEBUG
                    }
                    None => log_level(d),
                }),
                (_, S(d)) => Val::S(stored.unwrap_or(d).to_owned()),
                (c, I(d)) => {
                    let n = stored
                        .and_then(ed2k_formats::amule_conf::parse_long)
                        .map_or(d, |v| v as u64);
                    Val::I(match c {
                        Conv::Invert => u64::from(n == 0),
                        Conv::Scale(k) => n.saturating_mul(k),
                        _ => n,
                    })
                }
            };
            values.insert(r.tag, v);
        }
        let mut s = PrefStore {
            config: config.to_owned(),
            values,
            user_hash: runtime.user_hash,
            shared: runtime.shared.clone(),
            allowed_roots: read_lines(&config.join("allowed-remote-dirs.dat")),
            server_urls: read_lines(&config.join("addresses.dat")),
            listening: runtime.listening,
            categories: load_categories(conf),
        };
        s.sync_verbose();
        // The old `AdvertiseIPv6=1`, with no mode, is Always.
        if conf.get("/eMule/AdvertiseIPv6Mode").is_none()
            && conf
                .get("/eMule/AdvertiseIPv6")
                .and_then(ed2k_formats::amule_conf::parse_long)
                .is_some_and(|v| v != 0)
        {
            s.values.insert(EC_TAG_CONN_ADVERTISE_IPV6_MODE, Val::I(1));
        }
        s.sync_advertise_bool();
        // What is in use where amule.conf says nothing.
        let fill = |s: &mut PrefStore, tag: u16, key: &str, v: Val| {
            if conf.get(key).is_none() {
                s.values.insert(tag, v);
            }
        };
        fill(
            &mut s,
            EC_TAG_DIRECTORIES_INCOMING,
            "/eMule/IncomingDir",
            Val::S(runtime.incoming.clone()),
        );
        fill(
            &mut s,
            EC_TAG_DIRECTORIES_TEMP,
            "/eMule/TempDir",
            Val::S(runtime.temp.clone()),
        );
        fill(
            &mut s,
            EC_TAG_ONLINESIG_DIRECTORY,
            "/eMule/OSDirectory",
            Val::S(config.display().to_string()),
        );
        if runtime.max_connections != 0 {
            fill(
                &mut s,
                EC_TAG_CONN_MAX_CONN,
                "/eMule/MaxConnections",
                Val::I(runtime.max_connections.into()),
            );
        }
        s
    }

    fn int(&self, tag: u16) -> u64 {
        match self.values.get(&tag) {
            Some(Val::I(n)) => *n,
            _ => 0,
        }
    }

    fn text(&self, tag: u16) -> String {
        match self.values.get(&tag) {
            Some(Val::S(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// How many categories there are, the default one included.
    /// Each category's folder, by index (the default one's empty: the
    /// incoming folder), for the downloads completed in it.
    pub fn category_dirs(&self) -> Vec<std::path::PathBuf> {
        self.categories
            .iter()
            .map(|c| c.path.clone().into())
            .collect()
    }

    pub fn category_count(&self) -> u32 {
        self.categories.len() as u32
    }

    /// `CEC_Category_Tag(index, detail)`.
    fn category_tag(&self, index: usize, detail: u8) -> Tag {
        let c = &self.categories[index];
        let mut t = Tag::int(EC_TAG_CATEGORY, index as u64);
        if detail != EC_DETAIL_CMD {
            t = t
                .with(Tag::string(EC_TAG_CATEGORY_PATH, &c.path))
                .with(Tag::string(EC_TAG_CATEGORY_COMMENT, &c.comment))
                .with(Tag::int(EC_TAG_CATEGORY_COLOR, c.color.into()))
                .with(Tag::int(EC_TAG_CATEGORY_PRIO, c.prio.into()));
        }
        t.with(Tag::string(EC_TAG_CATEGORY_TITLE, &c.title))
    }

    /// The category a request's single `EC_TAG_CATEGORY` describes.
    fn category_of(t: &Tag) -> Category {
        Category {
            title: t.child_str(EC_TAG_CATEGORY_TITLE),
            path: t.child_str(EC_TAG_CATEGORY_PATH),
            comment: t.child_str(EC_TAG_CATEGORY_COMMENT),
            color: t.child_int(EC_TAG_CATEGORY_COLOR) as u32,
            prio: t.child_int(EC_TAG_CATEGORY_PRIO) as u8,
        }
    }

    /// `UpdateCategory`: the folder must be one or be made, else the old
    /// one is kept and false returned; the rest is taken either way.
    fn update_category(&mut self, index: usize, new: Category) -> bool {
        let path = Path::new(&new.path);
        let usable =
            !new.path.is_empty() && (path.is_dir() || std::fs::create_dir_all(path).is_ok());
        let c = &mut self.categories[index];
        if usable {
            c.path = new.path;
        }
        c.title = new.title;
        c.comment = new.comment;
        c.color = new.color;
        c.prio = new.prio;
        self.save_categories();
        usable
    }

    /// `EC_OP_CREATE_CATEGORY`: a new category, its folder inside the
    /// allowed roots (none given: the incoming folder).
    pub fn create_category(&mut self, t: &Tag) -> CategoryResult {
        // `CPreferences::MaxCategories` (aMule-org #2766): 99, the default
        // one included, where the GUIs stop; past 255 an index would wrap
        // onto the default category.
        if self.categories.len() >= MAX_CATEGORIES {
            return CategoryResult::Refused {
                index: None,
                folder: None,
                message: "Only 99 categories are supported.",
            };
        }
        let mut new = Self::category_of(t);
        if !new.path.is_empty() {
            match self.allowed(&new.path) {
                Some(canonical) => new.path = canonical,
                None => {
                    return CategoryResult::Refused {
                        index: None,
                        folder: Some(new.path),
                        message: "The category folder is outside the allowed remote directories \
                                  (allowed-remote-dirs.dat in the config folder, one folder a line, \
                                  restart after a change).",
                    }
                }
            }
        }
        // `CreateCategory`: the incoming folder until a usable one is set.
        self.categories.push(Category {
            path: self.text(EC_TAG_DIRECTORIES_INCOMING),
            ..Default::default()
        });
        let index = self.categories.len() - 1;
        if self.update_category(index, new) {
            CategoryResult::Done
        } else {
            CategoryResult::PathKept {
                index: index as u32,
                path: self.categories[index].path.clone(),
            }
        }
    }

    /// `EC_OP_UPDATE_CATEGORY`: an existing category; a change of its
    /// folder only inside the allowed roots.
    pub fn update_category_from(&mut self, t: &Tag) -> CategoryResult {
        let index = t.as_int();
        if index >= self.categories.len() as u64 {
            return CategoryResult::Refused {
                index: Some(index as u32),
                folder: None,
                message: "No such category.",
            };
        }
        let index = index as usize;
        let mut new = Self::category_of(t);
        if !new.path.is_empty() && !same_dir(&new.path, &self.categories[index].path) {
            match self.allowed(&new.path) {
                Some(canonical) => new.path = canonical,
                None => {
                    return CategoryResult::Refused {
                        index: None,
                        folder: Some(new.path),
                        message: "The category folder is outside the allowed remote directories \
                                  (allowed-remote-dirs.dat in the config folder, one folder a line, \
                                  restart after a change).",
                    }
                }
            }
        }
        if self.update_category(index, new) {
            CategoryResult::Done
        } else {
            CategoryResult::PathKept {
                index: index as u32,
                path: self.categories[index].path.clone(),
            }
        }
    }

    /// `EC_OP_DELETE_CATEGORY` (`CategoryDelete`): any but the default one.
    pub fn delete_category(&mut self, index: u64) -> CategoryResult {
        if index == 0 {
            return CategoryResult::Refused {
                index: Some(0),
                folder: None,
                message: "The default category cannot be deleted.",
            };
        }
        if index >= self.categories.len() as u64 {
            return CategoryResult::Refused {
                index: Some(index as u32),
                folder: None,
                message: "No such category.",
            };
        }
        self.categories.remove(index as usize);
        self.save_categories();
        CategoryResult::Done
    }

    /// `SaveCats`: `/General/Count` and a `Cat#N` group each, the default
    /// one not among them; the groups of deleted ones removed.
    fn save_categories(&self) {
        if self.config.as_os_str().is_empty() {
            return;
        }
        let r = crate::config::update_conf(&self.config, |conf| {
            conf.set("/General/Count", &(self.categories.len() - 1).to_string());
            for (i, c) in self.categories.iter().enumerate().skip(1) {
                conf.set(&format!("/Cat#{i}/Title"), &c.title);
                conf.set(&format!("/Cat#{i}/Incoming"), &c.path);
                conf.set(&format!("/Cat#{i}/Comment"), &c.comment);
                conf.set(&format!("/Cat#{i}/Color"), &c.color.to_string());
                conf.set(&format!("/Cat#{i}/Priority"), &c.prio.to_string());
            }
            let mut i = self.categories.len();
            loop {
                let mut any = false;
                for key in ["Title", "Incoming", "Comment", "Color", "Priority"] {
                    any |= conf.remove(&format!("/Cat#{i}/{key}"));
                }
                if !any {
                    break;
                }
                i += 1;
            }
        });
        if let Err(e) = r {
            warn!("{e}");
        }
    }

    /// `IPFilterURL`.
    pub fn ipfilter_url(&self) -> String {
        self.text(EC_TAG_IPFILTER_UPDATE_URL)
    }

    /// `SetKadNodesUrl`.
    pub fn set_kad_nodes_url(&mut self, url: &str) {
        if self.text(EC_TAG_KADEMLIA_UPDATE_URL) != url {
            self.values
                .insert(EC_TAG_KADEMLIA_UPDATE_URL, Val::S(url.to_owned()));
            self.save(&[EC_TAG_KADEMLIA_UPDATE_URL]);
        }
    }

    /// `SetIPFilterURL`: an update's URL is remembered (`CIPFilter::Update`).
    pub fn set_ipfilter_url(&mut self, url: &str) {
        if self.text(EC_TAG_IPFILTER_UPDATE_URL) != url {
            self.values
                .insert(EC_TAG_IPFILTER_UPDATE_URL, Val::S(url.to_owned()));
            self.save(&[EC_TAG_IPFILTER_UPDATE_URL]);
        }
    }

    /// `/eMule/IncomingDir`, as configured (empty: the default).
    pub fn incoming(&self) -> String {
        self.text(EC_TAG_DIRECTORIES_INCOMING)
    }

    pub fn nick(&self) -> String {
        self.text(EC_TAG_USER_NICK)
    }

    pub fn check_new_version(&self) -> bool {
        self.int(EC_TAG_GENERAL_CHECK_NEW_VERSION) != 0
    }

    /// `/eMule/MaxUpload` and `MaxDownload`, KiB/s, 0 for no limit.
    pub fn limits(&self) -> (u64, u64) {
        (self.int(EC_TAG_CONN_MAX_UL), self.int(EC_TAG_CONN_MAX_DL))
    }

    /// The switches aMule reads each time it needs them, so a change
    /// applies at once.
    pub fn ip_filter_settings(&self) -> FilterSettings {
        FilterSettings {
            clients: self.int(EC_TAG_IPFILTER_CLIENTS) != 0,
            servers: self.int(EC_TAG_IPFILTER_SERVERS) != 0,
            level: self.int(EC_TAG_IPFILTER_LEVEL).min(255) as u32,
        }
    }

    pub fn switches(&self) -> Switches {
        Switches {
            new_files_paused: self.int(EC_TAG_FILES_NEW_PAUSED) != 0,
            add_servers_from_server: self.int(EC_TAG_SERVERS_ADD_FROM_SERVER) != 0,
            add_servers_from_client: self.int(EC_TAG_SERVERS_ADD_FROM_CLIENT) != 0,
            reconnect: self.int(EC_TAG_CONN_RECONNECT) != 0,
            static_only: self.int(EC_TAG_SERVERS_AUTOCONN_STATIC_ONLY) != 0,
            score: self.int(EC_TAG_SERVERS_USE_SCORE_SYSTEM) != 0,
            dead_server_retries: (self.int(EC_TAG_SERVERS_REMOVE_DEAD) != 0).then(|| {
                self.int(EC_TAG_SERVERS_DEAD_SERVER_RETRIES)
                    .min(u32::MAX.into()) as u32
            }),
            share_hidden: self.int(EC_TAG_DIRECTORIES_SHARE_HIDDEN) != 0,
            auto_rescan: self.int(EC_TAG_DIRECTORIES_AUTO_RESCAN) != 0,
            kad_strict_aich: self.int(EC_TAG_KADEMLIA_STRICT_AICH_PUBLISHERS) != 0,
            kad_node_protection: self.int(EC_TAG_SECURITY_KAD_NODE_PROTECTION) != 0,
            kad_protocol10: self.int(EC_TAG_KADEMLIA_PROTOCOL10) != 0,
            smart_id_check: self.int(EC_TAG_SERVERS_SMART_ID_CHECK) != 0,
            safe_connect: self.int(EC_TAG_SERVERS_SAFE_SERVER_CONNECT) != 0,
            share_exclude: remule_core::share_exclude::ShareExclude::new(
                &self.text(EC_TAG_DIRECTORIES_EXCLUDE_PATTERNS),
                self.int(EC_TAG_DIRECTORIES_EXCLUDE_REGEX) != 0,
            ),
            new_auto_up: self.int(EC_TAG_FILES_NEW_AUTO_UL_PRIO) != 0,
            media_metadata: self.media_metadata_enabled(),
            new_auto_down: self.int(EC_TAG_FILES_NEW_AUTO_DL_PRIO) != 0,
            alloc_full: self.int(EC_TAG_FILES_ALLOC_FULL_SIZE) != 0,
            sparse: self.int(EC_TAG_FILES_CREATE_NORMAL) == 0,
            verbose: self.log_level() == LOG_DEBUG,
            log_level: self.log_level().min(3) as u8,
            advertise_ipv6: self.int(EC_TAG_CONN_ADVERTISE_IPV6_MODE).min(2) as u8,
            natt_utp_first: self.int(EC_TAG_CONN_NATT_PREFERRED_TRANSPORT) == 1,
            verbose_logfile: self.int(EC_TAG_CORETW_VERBOSE_LOGFILE) != 0,
            obfuscation: remule_core::obfuscation::Obfuscation {
                supported: self.int(EC_TAG_SECURITY_OBFUSCATION_SUPPORTED) != 0,
                requested: self.int(EC_TAG_SECURITY_OBFUSCATION_REQUESTED) != 0,
                required: self.int(EC_TAG_SECURITY_OBFUSCATION_REQUIRED) != 0,
            },
            online_sig: self.int(EC_TAG_ONLINESIG_ENABLED) != 0,
            online_sig_every: std::time::Duration::from_secs(self.int(EC_TAG_ONLINESIG_UPDATE)),
            min_free_space: crate::config::min_free_space(
                self.int(EC_TAG_FILES_CHECK_FREE_SPACE) != 0,
                self.int(EC_TAG_FILES_MIN_FREE_SPACE),
            ),
            kad_max_searches: crate::client::kad_max_searches(
                self.int(EC_TAG_CORETW_KAD_MAX_SEARCHES),
            ),
            kad_reask: crate::client::kad_reask(self.int(EC_TAG_CORETW_KAD_REASK_MS) / 60000),
            server_keepalive: std::time::Duration::from_millis(
                self.int(EC_TAG_CORETW_SRV_KEEPALIVE_TIMEOUT),
            ),
            accelerated_publication: self.int(EC_TAG_SERVERS_ED2K_ACCELERATED_PUBLICATION) != 0,
            sec_ident: self.int(EC_TAG_SECURITY_USE_SECIDENT) != 0,
            udp_disabled: self.int(EC_TAG_CONN_UDP_DISABLE) != 0,
        }
    }

    /// The queues' settings a change applies to while running.
    pub fn tuning(&self) -> remule_core::downloader::Tuning {
        remule_core::downloader::Tuning {
            slot_allocation_kbps: self
                .int(EC_TAG_CONN_SLOT_ALLOCATION)
                .clamp(1, u32::MAX.into()) as u32,
            extra_upload_slots: self.int(EC_TAG_CONN_EXTRA_UPLOAD_SLOTS) != 0,
            max_sources_per_file: usize::from(self.int(EC_TAG_CONN_MAX_FILE_SOURCES) as u16),
            max_connections: usize::from(self.int(EC_TAG_CONN_MAX_CONN) as u16),
            max_served_buddies: self.int(EC_TAG_CORETW_KAD_MAX_SERVED_BUDDIES).clamp(4, 16)
                as usize,
            max_conn_per_five: usize::from(self.int(EC_TAG_CORETW_MAX_CONN_PER_FIVE) as u16),
            start_next_file: self.int(EC_TAG_FILES_START_NEXT_PAUSED) != 0,
            start_next_same_cat: self.int(EC_TAG_FILES_RESUME_SAME_CAT) != 0,
            start_next_alpha: self.int(EC_TAG_FILES_START_NEXT_ALPHA) != 0,
            paranoid: self.int(EC_TAG_IPFILTER_PARANOID) != 0,
            preview_prio: self.int(EC_TAG_FILES_PREVIEW_PRIO) != 0,
            file_buffer: self.int(EC_TAG_CORETW_FILEBUFFER),
            ich: self.int(EC_TAG_FILES_ICH_ENABLED) != 0,
            // `IsCommentFiltered`: with the switch on.
            comment_filter: (self.int(EC_TAG_MSGFILTER_FILTER_COMMENTS) != 0)
                .then(|| self.text(EC_TAG_MSGFILTER_COMMENT_KEYWORDS)),
            // `SetWriteBufferLimitMiB`: 1 to 1024 MiB.
            write_buffer_limit: self
                .int(EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB)
                .clamp(1, 1024)
                << 20,
            aich_trust_every_hash: self.int(EC_TAG_FILES_AICH_TRUST) != 0,
            src_seeds: self.int(EC_TAG_FILES_SAVE_SOURCES) != 0,
            endgame: self.int(EC_TAG_FILES_ENDGAME) != 0,
            see_shares: self.int(EC_TAG_SECURITY_CAN_SEE_SHARES).min(2) as u8,
            filter_lan: self.int(EC_TAG_IPFILTER_FILTER_LAN) != 0,
            chat: self.chat(),
            reask: std::time::Duration::from_secs(
                60 * (self.int(EC_TAG_CORETW_SOURCE_REASK_MS) / 60000).clamp(15, 60),
            ),
            // `SetQueueSize`: hundreds, kept in a byte.
            queue_size: usize::from((self.int(EC_TAG_CORETW_UL_QUEUE) / 100) as u8) * 100,
        }
    }

    /// `GetPort`, `GetUDPPort`.
    pub fn ports(&self) -> (u16, u16) {
        (
            self.int(EC_TAG_CONN_TCP_PORT) as u16,
            self.int(EC_TAG_CONN_UDP_PORT) as u16,
        )
    }

    /// `GetAddress`, `GetNetworkInterface`: where the P2P sockets bind.
    pub fn bind_to(&self) -> (String, String) {
        (
            self.text(EC_TAG_CONN_BIND_ADDRESS),
            self.text(EC_TAG_CONN_BIND_INTERFACE),
        )
    }

    /// `RebindP2PSockets` failed: the ports put back as they were, and
    /// saved so.
    pub fn restore_ports(&mut self, tcp: u16, udp: u16) {
        self.values.insert(EC_TAG_CONN_TCP_PORT, Val::I(tcp.into()));
        self.values.insert(EC_TAG_CONN_UDP_PORT, Val::I(udp.into()));
        self.listening = (tcp, udp);
        self.save(&[EC_TAG_CONN_TCP_PORT, EC_TAG_CONN_UDP_PORT]);
    }

    /// The ports the daemon now holds, its own to keep when asked again.
    pub fn set_listening(&mut self, tcp: u16, udp: u16) {
        self.listening = (tcp, udp);
    }

    /// `AutoServerlist` (`/eMule/Serverlist`).
    pub fn auto_serverlist(&self) -> bool {
        self.int(EC_TAG_SERVERS_AUTO_UPDATE) != 0
    }

    /// `GetNetworkED2K`, `GetNetworkKademlia`.
    pub fn networks(&self) -> (bool, bool) {
        (
            self.int(EC_TAG_NETWORK_ED2K) != 0,
            self.int(EC_TAG_NETWORK_KADEMLIA) != 0,
        )
    }

    /// The message filter.
    pub fn chat(&self) -> remule_core::chat::ChatPrefs {
        remule_core::chat::ChatPrefs {
            filter: self.int(EC_TAG_MSGFILTER_ENABLED) != 0,
            filter_all: self.int(EC_TAG_MSGFILTER_ALL) != 0,
            filter_words: self.int(EC_TAG_MSGFILTER_BY_KEYWORD) != 0,
            words: self.text(EC_TAG_MSGFILTER_KEYWORDS),
            friends_only: self.int(EC_TAG_MSGFILTER_FRIENDS) != 0,
            valid_sources_only: self.int(EC_TAG_MSGFILTER_SECURE) != 0,
            show_in_log: self.int(EC_TAG_MSGFILTER_SHOW_IN_LOG) != 0,
            advanced_spam: self.int(EC_TAG_MSGFILTER_ADVANCED) != 0,
            captchas: self.int(EC_TAG_MSGFILTER_CAPTCHA) != 0,
        }
    }

    /// `/eMule/LogLevel`; INFO when none is held.
    fn log_level(&self) -> u64 {
        match self.values.get(&EC_TAG_CORETW_LOG_LEVEL) {
            Some(Val::I(n)) => *n,
            _ => LOG_INFO,
        }
    }

    /// The advertise boolean told to clients that know only it: on at
    /// Always (`IPv6AdvertisingModeAsECBool`).
    fn sync_advertise_bool(&mut self) {
        let always = self.int(EC_TAG_CONN_ADVERTISE_IPV6_MODE) == 1;
        self.values
            .insert(EC_TAG_CONN_ADVERTISE_IPV6, Val::I(always.into()));
    }

    /// The verbose flag told to clients that know only it: on at DEBUG.
    fn sync_verbose(&mut self) {
        let debug = self.log_level() == LOG_DEBUG;
        self.values
            .insert(EC_TAG_CORETW_VERBOSE, Val::I(debug.into()));
    }

    /// `/MediaMetadata/Enabled` set, for tests that do not read a config.
    #[cfg(test)]
    pub(crate) fn set_media_enabled(&mut self, on: bool) {
        self.values
            .insert(EC_TAG_FILES_MEDIA_METADATA_ENABLED, Val::I(on.into()));
    }

    /// `IsMediaMetadataAvailable`, as the daemon finds it: told on the
    /// Files page (`EC_TAG_FILES_MEDIA_METADATA_AVAILABLE`).
    pub fn set_media_available(&mut self, on: bool) {
        self.values
            .insert(EC_TAG_FILES_MEDIA_METADATA_AVAILABLE, Val::I(on.into()));
    }

    /// `/MediaMetadata/Enabled`
    pub fn media_metadata_enabled(&self) -> bool {
        self.int(EC_TAG_FILES_MEDIA_METADATA_ENABLED) != 0
    }

    /// `/eMule/GeoIPEnabled`
    pub fn geoip_enabled(&self) -> bool {
        self.int(EC_TAG_IP2COUNTRY_ENABLED) != 0
    }

    /// The GeoIP preferences.
    pub fn geoip_settings(&self) -> crate::geoip::Settings {
        crate::geoip::Settings {
            enabled: self.geoip_enabled(),
            source: crate::geoip::Source::from_code(self.int(EC_TAG_IP2COUNTRY_SOURCE)),
            custom_url: self.text(EC_TAG_IP2COUNTRY_CUSTOM_URL),
            maxmind_license: self.text(EC_TAG_IP2COUNTRY_MAXMIND_LICENSE),
            auto_update: self.int(EC_TAG_IP2COUNTRY_AUTO_UPDATE) != 0,
        }
    }

    /// `CProxyData`: the proxy outgoing connections go through, if any.
    pub fn proxy(&self) -> Option<remule_net::proxy::Proxy> {
        crate::config::proxy_of(crate::config::ProxyPrefs {
            enabled: self.int(EC_TAG_PROXY_ENABLE) != 0,
            kind: self.int(EC_TAG_PROXY_TYPE) as i64,
            host: self.text(EC_TAG_PROXY_HOST),
            port: self.int(EC_TAG_PROXY_PORT) as i64,
            auth: self.int(EC_TAG_PROXY_AUTH) != 0,
            user: self.text(EC_TAG_PROXY_USER),
            password: self.text(EC_TAG_PROXY_PASSWORD),
        })
    }

    /// `UPnPEnabled` and `UPnPECEnabled`: map the ports, and the EC one.
    pub fn upnp(&self) -> (bool, bool) {
        (
            self.int(EC_TAG_CONN_UPNP_ENABLED) != 0,
            self.int(EC_TAG_EXTERNALCONN_UPNP) != 0,
        )
    }

    /// `/eMule/SharedFileReverifyDays` (0: off).
    pub fn reverify_days(&self) -> u32 {
        self.int(EC_TAG_FILES_SHARED_REVERIFY_DAYS)
            .min(u32::MAX.into()) as u32
    }

    /// `/eMule/UploadCapacity` and `DownloadCapacity`, kB/s, for the graphs.
    pub fn capacities(&self) -> (u64, u64) {
        (self.int(EC_TAG_CONN_UL_CAP), self.int(EC_TAG_CONN_DL_CAP))
    }

    /// A page as `CEC_Prefs_Packet` builds it.
    fn page(&self, page: u16) -> Tag {
        let mut t = Tag::empty(page);
        for r in rows_of(page) {
            if r.access == WriteOnly {
                continue;
            }
            let tag = match (r.enc, self.values.get(&r.tag)) {
                (Flag, Some(Val::I(n))) => (*n != 0).then(|| Tag::empty(r.tag)),
                (Int, Some(Val::I(n))) => Some(Tag::int(r.tag, *n)),
                (Str, Some(Val::S(s))) => Some(Tag::string(r.tag, s)),
                _ => None,
            };
            t.children.extend(tag);
            // What aMule adds after a row.
            match r.tag {
                // The web server's password, when one is set.
                EC_TAG_WEBSERVER_AUTORUN => {
                    if let Some(h) = md5_bytes(&self.text(EC_TAG_PASSWD_HASH)) {
                        t.children.push(Tag::hash(EC_TAG_PASSWD_HASH, h));
                    }
                }
                // The guest's, within the guest tag.
                EC_TAG_WEBSERVER_GUEST => {
                    if let (Some(g), Some(h)) = (
                        t.children
                            .last_mut()
                            .filter(|g| g.name == EC_TAG_WEBSERVER_GUEST),
                        md5_bytes(&self.text(WEB_LOW_PASSWORD)),
                    ) {
                        g.children.push(Tag::hash(EC_TAG_PASSWD_HASH, h));
                    }
                }
                // amuleapi's passwords: only whether each is set.
                EC_TAG_AMULEAPI_BIND if !self.config.as_os_str().is_empty() => {
                    let (admin, guest) = crate::api_credentials::state(&self.config);
                    if admin {
                        t.children.push(Tag::empty(EC_TAG_AMULEAPI_PASSWD));
                    }
                    if guest {
                        t.children.push(Tag::empty(EC_TAG_AMULEAPI_GUEST_PASSWD));
                    }
                }
                EC_TAG_USER_NICK => t.children.push(Tag::hash(EC_TAG_USER_HASH, self.user_hash)),
                // The resolver's live status, after its settings.
                EC_TAG_IP2COUNTRY_AUTO_UPDATE => {
                    let (path, loaded, downloading, result, source) =
                        crate::geoip::status(&self.config);
                    t.children
                        .push(Tag::string(EC_TAG_IP2COUNTRY_DB_PATH, &path));
                    t.children
                        .push(Tag::int(EC_TAG_IP2COUNTRY_DB_LOADED, u64::from(loaded)));
                    t.children.push(Tag::int(
                        EC_TAG_IP2COUNTRY_DOWNLOADING,
                        u64::from(downloading),
                    ));
                    t.children
                        .push(Tag::string(EC_TAG_IP2COUNTRY_LAST_RESULT, &result));
                    t.children
                        .push(Tag::string(EC_TAG_IP2COUNTRY_LOADED_SOURCE, &source));
                }
                // `AddDebugSettingsTags`: the debug categories and those
                // enabled.
                EC_TAG_CORETW_VERBOSE_LOGFILE => {
                    let all: Vec<String> = crate::applog::CATEGORIES
                        .iter()
                        .map(|c| c.to_string())
                        .collect();
                    t.children
                        .push(counted(EC_TAG_CORETW_DEBUG_CATEGORIES, &all));
                    t.children.push(counted(
                        EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED,
                        &crate::applog::enabled_categories(),
                    ));
                }
                EC_TAG_DIRECTORIES_TEMP => {
                    // As shared now: the folder lists may have changed.
                    let shared = if self.config.as_os_str().is_empty() {
                        self.shared.clone()
                    } else {
                        shared_list(&self.config)
                    };
                    t.children.push(counted(EC_TAG_DIRECTORIES_SHARED, &shared))
                }
                EC_TAG_SERVERS_AUTO_UPDATE => {
                    let mut l = Tag::empty(EC_TAG_SERVERS_URL_LIST);
                    l.children = self
                        .server_urls
                        .iter()
                        .map(|u| Tag::string(EC_TAG_STRING, u))
                        .collect();
                    t.children.push(l);
                }
                EC_TAG_SERVERS_MANUAL_HIGH_PRIO => t.children.push(Tag::string(
                    EC_TAG_SERVERS_UPDATE_URL,
                    self.server_urls.first().map_or("", String::as_str),
                )),
                EC_TAG_DIRECTORIES_EXCLUDE_REGEX => t.children.push(counted(
                    EC_TAG_DIRECTORIES_ALLOWED_ROOTS,
                    &self.allowed_roots,
                )),
                _ => {}
            }
        }
        t
    }

    /// `EC_OP_GET_PREFERENCES`: the pages `EC_TAG_SELECT_PREFS` asks for. A
    /// single category is not told, as aMule tells none until there are two.
    pub fn reply(&self, req: &Packet) -> Packet {
        let selection = req.tag(EC_TAG_SELECT_PREFS).map_or(0, Tag::as_int) as u32;
        let mut out = Packet::new(EC_OP_SET_PREFERENCES).with_detail(EC_DETAIL_UPDATE);
        // The categories only once there is more than the default one.
        if selection & EC_PREFS_CATEGORIES != 0 && self.categories.len() > 1 {
            let detail = req
                .tag(EC_TAG_DETAIL_LEVEL)
                .map_or(EC_DETAIL_FULL, |t| t.as_int() as u8);
            let mut cats = Tag::empty(EC_TAG_PREFS_CATEGORIES);
            cats.children = (0..self.categories.len())
                .map(|i| self.category_tag(i, detail))
                .collect();
            out = out.with(cats);
        }
        for &(bit, page) in PAGES {
            if selection & bit != 0 {
                out = out.with(self.page(page));
            }
        }
        out
    }

    /// `EC_OP_SET_PREFERENCES`: what the request carries applied and saved,
    /// as `CEC_Prefs_Packet::Apply` and the handler around it do. `NOOP`, or
    /// `FAILED` with what was refused; the rest is applied either way.
    pub fn apply(&mut self, req: &Packet) -> Packet {
        // amulegui and amuleapi send FULL: every flag carried by value.
        let full = req
            .tag(EC_TAG_DETAIL_LEVEL)
            .is_none_or(|t| t.as_int() == u64::from(EC_DETAIL_FULL));
        let mode_before = self.int(EC_TAG_CONN_ADVERTISE_IPV6_MODE);
        let families_before = self.int(EC_TAG_CONN_ADDRESS_FAMILIES);
        let old_tcp = self.int(EC_TAG_CONN_TCP_PORT);
        let old_udp = self.int(EC_TAG_CONN_UDP_PORT);
        let mut changed: Vec<u16> = Vec::new();
        let mut refused: Vec<String> = Vec::new();

        // `Apply`: the server list sources checked before any other
        // preference changes; one not valid fails the whole request.
        if let Some(page) = req.tags.iter().find(|t| t.name == SERVERS) {
            let urls = if let Some(list) = page.child(EC_TAG_SERVERS_URL_LIST) {
                Some(server_url_list(list))
            } else {
                // `SetEd2kServersUrl`: the first source replaced, the rest
                // kept; empty, it is dropped.
                page.child(EC_TAG_SERVERS_UPDATE_URL).map(|u| {
                    let mut urls = self.server_urls.clone();
                    if !urls.is_empty() {
                        urls.remove(0);
                    }
                    let u = u.as_str();
                    if !u.is_empty() {
                        urls.insert(0, u);
                    }
                    let mut list = Tag::empty(EC_TAG_SERVERS_URL_LIST);
                    list.children = urls.iter().map(|u| Tag::string(EC_TAG_STRING, u)).collect();
                    server_url_list(&list)
                })
            };
            match urls {
                None => {}
                Some(Some(urls)) => self.set_server_urls(urls),
                Some(None) => {
                    return Packet::new(EC_OP_FAILED).with(Tag::string(
                        EC_TAG_STRING,
                        &format!(
                            "Could not save server list sources to {}. Check the URLs and \
                             file permissions.",
                            self.config.join("addresses.dat").display()
                        ),
                    ));
                }
            }
        }
        for page in &req.tags {
            if !PAGES.iter().any(|&(_, p)| p == page.name) {
                continue;
            }
            // `ApplyDebugSettingsTags`: the categories listed on, the rest
            // off, and kept in `amule.conf` (`/Debug/Cat_<name>`).
            if let Some(list) = page.child(EC_TAG_CORETW_DEBUG_CATEGORIES_ENABLED) {
                let on: Vec<String> = list
                    .children
                    .iter()
                    .filter(|t| t.name == EC_TAG_STRING)
                    .map(Tag::as_str)
                    .collect();
                crate::applog::set_enabled_categories(&on);
                if !self.config.as_os_str().is_empty() {
                    let on = crate::applog::enabled_categories();
                    if let Err(e) = crate::config::update_conf(&self.config, |conf| {
                        for c in crate::applog::CATEGORIES {
                            let v = if on.iter().any(|o| o == c) { "1" } else { "0" };
                            conf.set(&format!("/Debug/Cat_{c}"), v);
                        }
                    }) {
                        warn!("{e}");
                    }
                }
            }
            if page.name == REMOTE {
                self.apply_passwords(page, full, &mut changed);
            }
            for r in rows_of(page.name) {
                if !matches!(r.access, Rw | WriteOnly) {
                    continue;
                }
                // Hashes, applied above.
                if matches!(r.tag, EC_TAG_PASSWD_HASH | WEB_LOW_PASSWORD) {
                    continue;
                }
                let v = match (r.enc, page.child(r.tag)) {
                    // A value when sent by value, else its presence.
                    (Flag, Some(t)) => Val::I(u64::from(!t.is_int() || t.as_int() != 0)),
                    (Flag, None) if !full => Val::I(0),
                    (Int, Some(t)) => Val::I(t.as_int()),
                    (Str, Some(t)) => Val::S(t.as_str()),
                    _ => continue,
                };
                let v = match (r.tag, v) {
                    // `SetPort`: the server UDP socket is TCP+3.
                    (EC_TAG_CONN_TCP_PORT, Val::I(p)) if p + 3 > 65535 => {
                        warn!("TCP port can't be higher than 65532 due to server UDP socket being TCP+3");
                        info!("Default port will be used ({DEFAULT_TCP_PORT})");
                        Val::I(DEFAULT_TCP_PORT.into())
                    }
                    (EC_TAG_CONN_SLOT_ALLOCATION, Val::I(n)) => Val::I(n.max(1)),
                    // `IsIPv6BindAddress` (aMule-org #2776): the setting
                    // takes an IPv4 address or a host name.
                    (EC_TAG_CONN_BIND_ADDRESS, Val::S(a))
                        if remule_net::egress::is_ipv6_bind_address(&a) =>
                    {
                        warn!(
                            "Ignoring {a} for \"Bind local address to IP\": it takes an IPv4 \
                             address or a host name, not an IPv6 address."
                        );
                        continue;
                    }
                    // `SetSourceReaskTime`, `SetKadSourceReaskTime`: whole
                    // minutes within their ranges.
                    (EC_TAG_CORETW_SOURCE_REASK_MS, Val::I(ms)) => {
                        Val::I((ms / 60000).clamp(15, 60) * 60000)
                    }
                    // `SetKadMaxSourceSearches`: 5 to 50.
                    (EC_TAG_CORETW_KAD_MAX_SEARCHES, Val::I(n)) => Val::I(n.clamp(5, 50)),
                    // `SetWriteBufferLimitMiB`
                    (EC_TAG_CORETW_WRITE_BUFFER_LIMIT_MIB, Val::I(n)) => Val::I(n.clamp(1, 1024)),
                    // `SetKadMaxServedBuddies`: 4 to 16.
                    (EC_TAG_CORETW_KAD_MAX_SERVED_BUDDIES, Val::I(n)) => Val::I(n.clamp(4, 16)),
                    (EC_TAG_CORETW_KAD_REASK_MS, Val::I(ms)) => {
                        Val::I((ms / 60000).clamp(30, 60) * 60000)
                    }
                    // amuleweb joins the template onto its folders: a
                    // remote value must be a bare name (CWE-22). An
                    // unchanged one always passes.
                    (EC_TAG_WEBSERVER_TEMPLATE, Val::S(name))
                        if name != self.text(r.tag) && !is_bare_file_name(&name) =>
                    {
                        warn!(
                            "Refused a remote request to set the web-server template: the value \
                             must be a plain template name, not a path."
                        );
                        continue;
                    }
                    (EC_TAG_DIRECTORIES_INCOMING | EC_TAG_DIRECTORIES_TEMP, Val::S(dir)) => {
                        let current = self.text(r.tag);
                        if same_dir(&dir, &current) {
                            continue;
                        }
                        match self.allowed(&dir) {
                            Some(canonical) => Val::S(canonical),
                            None => {
                                refused.push(dir);
                                continue;
                            }
                        }
                    }
                    (_, v) => v,
                };
                if self.values.get(&r.tag) != Some(&v) {
                    self.values.insert(r.tag, v);
                    changed.push(r.tag);
                }
            }
        }
        // `ResolveAdvertiseIPv6ModeFromEC`: the mode when sent (0 to 2);
        // else the boolean, true giving Always, false taking Always back to
        // When verified and leaving Never as it is.
        if let Some(c) = req.tags.iter().find(|t| t.name == CONN) {
            if let Some(m) = c.child(EC_TAG_CONN_ADVERTISE_IPV6_MODE) {
                if m.as_int() > 2 {
                    self.values
                        .insert(EC_TAG_CONN_ADVERTISE_IPV6_MODE, Val::I(mode_before));
                }
            } else if let Some(b) = c.child(EC_TAG_CONN_ADVERTISE_IPV6) {
                let mode = if !b.is_int() || b.as_int() != 0 {
                    1
                } else if mode_before == 1 {
                    0
                } else {
                    mode_before
                };
                self.values
                    .insert(EC_TAG_CONN_ADVERTISE_IPV6_MODE, Val::I(mode));
                if !changed.contains(&EC_TAG_CONN_ADVERTISE_IPV6_MODE) {
                    changed.push(EC_TAG_CONN_ADVERTISE_IPV6_MODE);
                }
            }
            // `FamiliesFromSetting`: 0 or 1; another value kept out.
            if self.int(EC_TAG_CONN_ADDRESS_FAMILIES) > 1 {
                self.values
                    .insert(EC_TAG_CONN_ADDRESS_FAMILIES, Val::I(families_before));
            }
        }
        self.sync_advertise_bool();
        // `ApplyLogLevel`: the level when sent; from an older client the
        // verbose flag, on meaning DEBUG, off INFO only from DEBUG.
        let tweaks = req.tags.iter().find(|t| t.name == TWEAKS);
        if let Some(t) = tweaks {
            if let Some(l) = t.child(EC_TAG_CORETW_LOG_LEVEL) {
                let n = l.as_int();
                self.values.insert(
                    EC_TAG_CORETW_LOG_LEVEL,
                    Val::I(if n <= 3 { n } else { LOG_INFO }),
                );
            } else if changed.contains(&EC_TAG_CORETW_VERBOSE) {
                let level = if self.int(EC_TAG_CORETW_VERBOSE) != 0 {
                    LOG_DEBUG
                } else if self.log_level() == LOG_DEBUG {
                    LOG_INFO
                } else {
                    self.log_level()
                };
                self.values.insert(EC_TAG_CORETW_LOG_LEVEL, Val::I(level));
                if !changed.contains(&EC_TAG_CORETW_LOG_LEVEL) {
                    changed.push(EC_TAG_CORETW_LOG_LEVEL);
                }
            }
        }
        self.sync_verbose();
        // `CheckUlDlRatio`: a low upload limit caps the download limit.
        if changed.contains(&EC_TAG_CONN_MAX_UL) || changed.contains(&EC_TAG_CONN_MAX_DL) {
            let (up, down) = (self.int(EC_TAG_CONN_MAX_UL), self.int(EC_TAG_CONN_MAX_DL));
            let capped = ul_dl_ratio(up, down);
            if capped != down {
                self.values.insert(EC_TAG_CONN_MAX_DL, Val::I(capped));
                changed.push(EC_TAG_CONN_MAX_DL);
            }
        }
        // The new P2P ports must be free (`RebindP2PSockets`); if not, the
        // old ones are kept and the rest stays applied.
        let mut network_message = String::new();
        let (tcp, udp) = (
            self.int(EC_TAG_CONN_TCP_PORT),
            self.int(EC_TAG_CONN_UDP_PORT),
        );
        if tcp != old_tcp || udp != old_udp {
            // The ports the daemon holds are its own to keep.
            let (tcp_in_use, udp_in_use) = self.listening;
            let check_tcp = tcp != old_tcp && tcp != u64::from(tcp_in_use);
            let check_udp = udp != old_udp && udp != u64::from(udp_in_use);
            let checked = match rebind_refusal(tcp, udp, self.int(EC_TAG_EXTERNALCONN_PORT)) {
                Some(why) => Err(why.to_owned()),
                None => ports_free(tcp as u16, udp as u16, check_tcp, check_udp),
            };
            if let Err(e) = checked {
                self.values.insert(EC_TAG_CONN_TCP_PORT, Val::I(old_tcp));
                self.values.insert(EC_TAG_CONN_UDP_PORT, Val::I(old_udp));
                changed.retain(|&t| t != EC_TAG_CONN_TCP_PORT && t != EC_TAG_CONN_UDP_PORT);
                warn!("{e}");
                network_message = e;
            }
        }
        self.save(&changed);
        // `EnableIP2Country`: the GeoIP settings changed, the database read
        // again (fetched when missing) or dropped; then "Update now".
        let geoip_tags = [
            EC_TAG_IP2COUNTRY_ENABLED,
            EC_TAG_IP2COUNTRY_SOURCE,
            EC_TAG_IP2COUNTRY_CUSTOM_URL,
            EC_TAG_IP2COUNTRY_MAXMIND_LICENSE,
            EC_TAG_IP2COUNTRY_AUTO_UPDATE,
        ];
        if changed.iter().any(|t| geoip_tags.contains(t)) {
            crate::geoip::configure(&self.config, self.geoip_settings(), String::new(), false);
        }
        let update_now = req
            .tags
            .iter()
            .filter(|p| p.name == EC_TAG_PREFS_IP2COUNTRY)
            .filter_map(|p| p.child(EC_TAG_IP2COUNTRY_UPDATE_NOW))
            .any(|t| !t.is_int() || t.as_int() != 0);
        if update_now {
            crate::geoip::spawn_update(true);
        }

        let failed = !network_message.is_empty() || !refused.is_empty();
        let mut out = Packet::new(if failed { EC_OP_FAILED } else { EC_OP_NOOP });
        let mut message = network_message;
        if !refused.is_empty() {
            for dir in &refused {
                out = out.with(Tag::string(EC_TAG_SHAREDDIR_REJECTED, dir).with(Tag::int(
                    EC_TAG_SHAREDDIR_ERROR,
                    SHAREDDIR_ERR_OUTSIDE_ROOTS,
                )));
            }
            if !message.is_empty() {
                message.push('\n');
            }
            message.push_str(
                "One or more folders were outside the allowed remote directories and were left \
                 unchanged (allowed-remote-dirs.dat in the config folder, one folder a line, \
                 restart after a change).",
            );
        }
        if !message.is_empty() {
            out = out.with(Tag::string(EC_TAG_STRING, &message));
        }
        out
    }

    /// `IsRemoteDirChangeAllowed`: inside one of the allowed roots, as its
    /// canonical path. None allowed when no roots are configured.
    fn allowed(&self, dir: &str) -> Option<String> {
        let canonical = canonical_for_containment(Path::new(dir))?;
        within_roots(&canonical, &self.allowed_roots).then(|| canonical.display().to_string())
    }

    fn set_server_urls(&mut self, urls: Vec<String>) {
        if urls == self.server_urls {
            return;
        }
        let mut text = urls.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        match std::fs::write(self.config.join("addresses.dat"), text) {
            Ok(()) => self.server_urls = urls,
            Err(e) => warn!("addresses.dat: {e}"),
        }
    }

    /// The changed preferences written to `amule.conf`.
    /// The passwords a remote-control page carries, as `Apply` and
    /// `AmuleApiCredentials::ApplyPrefs` take them: the web server's kept
    /// as MD5s; amuleapi's stretched into `amuleapi-passwords` (an admin
    /// password only set, never cleared; the guest's on, off or left).
    fn apply_passwords(&mut self, page: &Tag, full: bool, changed: &mut Vec<u16>) {
        let md5 = |t: &Tag| {
            t.child(EC_TAG_PASSWD_HASH)
                .and_then(Tag::as_hash)
                .map(|h| remule_ec::model::hash_hex(&h))
        };
        let web = [
            (EC_TAG_PASSWD_HASH, md5(page)),
            (
                WEB_LOW_PASSWORD,
                page.child(EC_TAG_WEBSERVER_GUEST).and_then(md5),
            ),
        ];
        for (tag, v) in web {
            if let Some(v) = v.map(Val::S) {
                if self.values.get(&tag) != Some(&v) {
                    self.values.insert(tag, v);
                    changed.push(tag);
                }
            }
        }
        if self.config.as_os_str().is_empty() {
            return;
        }
        let guest = page.child(EC_TAG_AMULEAPI_GUEST_PASSWD);
        let change = crate::api_credentials::Change {
            admin_md5: page.child(EC_TAG_AMULEAPI_PASSWD).and_then(md5),
            guest_enabled: match guest {
                Some(t) => !t.is_int() || t.as_int() != 0,
                // Left alone by a request that names only what changes.
                None if full => crate::api_credentials::state(&self.config).1,
                None => false,
            },
            guest_md5: guest.and_then(md5),
        };
        if let Err(e) = crate::api_credentials::apply(&self.config, &change) {
            warn!("Could not save the amuleapi password: {e}");
        }
    }

    /// A new EC password's verifier written to `amule.conf`
    /// (`ECPasswordVerifier`); kept in memory only for a store not read
    /// from a config directory.
    pub fn save_ec_verifier(&self, encoded: &str) -> Result<(), String> {
        if self.config.as_os_str().is_empty() {
            return Ok(());
        }
        crate::config::update_conf(&self.config, |conf| {
            conf.set(
                ed2k_formats::amule_conf::keys::EC_PASSWORD_VERIFIER,
                encoded,
            );
        })
    }

    fn save(&self, changed: &[u16]) {
        // A store not read from a config directory keeps its changes.
        if changed.is_empty() || self.config.as_os_str().is_empty() {
            return;
        }
        let r = crate::config::update_conf(&self.config, |conf| {
            for &tag in changed {
                let Some(r) = find(tag) else { continue };
                if r.key.is_empty() {
                    continue;
                }
                let text = match (r.conv, self.values.get(&tag)) {
                    (Conv::GeoipSource, Some(Val::I(n))) => geoip_name(*n).to_owned(),
                    (Conv::LogLevel, Some(Val::I(n))) => log_level_name(*n).to_owned(),
                    (Conv::Invert, Some(Val::I(n))) => u64::from(*n == 0).to_string(),
                    (Conv::Scale(k), Some(Val::I(n))) => (n / k).to_string(),
                    (_, Some(Val::I(n))) => n.to_string(),
                    (_, Some(Val::S(s))) => s.clone(),
                    (_, None) => continue,
                };
                conf.set(r.key, &text);
            }
        });
        if let Err(e) = r {
            warn!("{e}");
        }
    }
}

/// `EC_SHAREDDIR_ERR_OUTSIDE_ROOTS`.
pub const SHAREDDIR_ERR_OUTSIDE_ROOTS: u64 = 3;

/// `CheckUlDlRatio`: below 4 kB/s up, at most 3 times as much down; below
/// 10, 4 times. 0 is no limit.
pub fn ul_dl_ratio(up: u64, down: u64) -> u64 {
    if up == 0 {
        down
    } else if up < 4 && (up * 3 < down || down == 0) {
        up * 3
    } else if (4..10).contains(&up) && (up * 4 < down || down == 0) {
        up * 4
    } else {
        down
    }
}

/// Whether the P2P sockets could listen on these ports: TCP, the client
/// UDP port and the server UDP port (TCP+3).
/// `RebindP2PSockets`' refusals, before any socket is touched: the TCP
/// port on the EC port, the server UDP port (TCP+3) past 65535 or on the
/// client UDP port.
pub(crate) fn rebind_refusal(tcp: u64, udp: u64, ec_port: u64) -> Option<&'static str> {
    if tcp == ec_port {
        Some(
            "The P2P TCP port conflicts with the External Connections port. \
             No sockets were changed.\n",
        )
    } else if tcp + 3 > 65535 {
        Some(
            "The P2P TCP port is too high for its associated server UDP port. \
             No sockets were changed.\n",
        )
    } else if tcp + 3 == udp {
        Some(
            "The client UDP port conflicts with the server UDP port (TCP+3). \
             No sockets were changed.\n",
        )
    } else {
        None
    }
}

fn ports_free(tcp: u16, udp: u16, tcp_changed: bool, udp_changed: bool) -> Result<(), String> {
    if tcp_changed {
        std::net::TcpListener::bind(("0.0.0.0", tcp))
            .map_err(|e| format!("Could not listen on TCP port {tcp}: {e}"))?;
        let server_udp = tcp.saturating_add(3);
        std::net::UdpSocket::bind(("0.0.0.0", server_udp))
            .map_err(|e| format!("Could not listen on UDP port {server_udp}: {e}"))?;
    }
    if udp_changed && udp != 0 {
        std::net::UdpSocket::bind(("0.0.0.0", udp))
            .map_err(|e| format!("Could not listen on UDP port {udp}: {e}"))?;
    }
    Ok(())
}

/// `EC_TAG_SERVERS_URL_LIST` as `Apply` takes it: an empty container or a
/// count of string children, each a valid URL; each kept once, in order.
/// `None`: refused.
pub(crate) fn server_url_list(list: &Tag) -> Option<Vec<String>> {
    let shape = (list.ty == EC_TAGTYPE_CUSTOM && list.data.is_empty())
        || (list.is_int() && list.as_int() == list.children.len() as u64);
    if !shape {
        return None;
    }
    let mut urls: Vec<String> = Vec::new();
    for t in &list.children {
        if t.name != EC_TAG_STRING || t.ty != EC_TAGTYPE_STRING {
            return None;
        }
        let url = t.as_str();
        if !crate::ec_servers::valid_list_url(&url) {
            return None;
        }
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    Some(urls)
}

/// A count with each item as a string child (`EC_TAG_DIRECTORIES_SHARED`).
fn counted(name: u16, items: &[String]) -> Tag {
    let mut t = Tag::int(name, items.len() as u64);
    t.children = items
        .iter()
        .map(|s| Tag::string(EC_TAG_STRING, s))
        .collect();
    t
}

/// `LoadCats`: the default category, then `Cat#1` to `/General/Count`;
/// one without a title or folder is skipped, a missing folder made.
fn load_categories(conf: &ed2k_formats::amule_conf::ConfFile) -> Vec<Category> {
    let mut out = vec![Category::default()];
    let count = conf
        .get("/General/Count")
        .and_then(ed2k_formats::amule_conf::parse_long)
        .unwrap_or(0);
    for i in 1..=count.max(0) {
        let get = |k: &str| {
            conf.get(&format!("/Cat#{i}/{k}"))
                .unwrap_or_default()
                .to_owned()
        };
        let num = |k: &str| {
            conf.get(&format!("/Cat#{i}/{k}"))
                .and_then(ed2k_formats::amule_conf::parse_long)
                .unwrap_or(0)
        };
        let c = Category {
            title: get("Title"),
            path: get("Incoming"),
            comment: get("Comment"),
            color: num("Color") as u32,
            prio: num("Priority") as u8,
        };
        if c.title.is_empty() || c.path.is_empty() {
            info!("Invalid category found, skipping");
            continue;
        }
        if !Path::new(&c.path).is_dir() {
            let _ = std::fs::create_dir_all(&c.path);
        }
        out.push(c);
    }
    out
}

/// `shareddir_list`: the explicit folders and the recursive roots.
fn shared_list(config: &Path) -> Vec<String> {
    let d = crate::config::shared_dir_intents(config);
    d.explicit.into_iter().chain(d.recursive).collect()
}

/// `CPath::CanonicalForContainment(true)`: absolute, the deepest folder
/// that exists resolved by the filesystem (symlinks, junctions, short
/// names) and the components below it put back, so a folder not made yet
/// can be checked. `None` for a path with a `..` in it (`IsContainedIn`
/// refuses those rather than resolving them) or one whose existing part
/// cannot be resolved.
pub fn canonical_for_containment(p: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if p.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let abs = if p.is_absolute() {
        p.to_owned()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.is_dir() {
        tail.push(existing.file_name()?.to_owned());
        existing = existing.parent()?;
    }
    let mut out = without_verbatim_prefix(existing.canonicalize().ok()?);
    for c in tail.iter().rev() {
        out.push(c);
    }
    Some(out)
}

/// Windows' `\\?\C:\...` from `canonicalize`, written as `C:\...`.
fn without_verbatim_prefix(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

/// Inside one of the roots, both compared as `canonical_for_containment`
/// gives them (`IsRemoteDirChangeAllowed`). None configured, none inside.
pub fn within_roots(canonical: &Path, roots: &[String]) -> bool {
    roots.iter().any(|r| {
        canonical_for_containment(Path::new(r)).is_some_and(|root| canonical.starts_with(root))
    })
}

/// A path as compared and stored: its containment form, else as given.
pub fn canonical(p: &Path) -> PathBuf {
    canonical_for_containment(p).unwrap_or_else(|| p.to_owned())
}

/// `CPath::IsSameDir`.
pub fn same_dir(a: &str, b: &str) -> bool {
    a == b || canonical(Path::new(a)) == canonical(Path::new(b))
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read(path)
        .map(|b| lines(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

/// `allowed-remote-dirs.dat` (`LoadAllowedRemoteDirRoots`): one folder a
/// line, blank lines and `#` comments left out.
pub fn allowed_remote_dirs(dir: &Path) -> Vec<String> {
    read_lines(&dir.join(ALLOWED_REMOTE_DIRS))
}

/// The path of `allowed-remote-dirs.dat` when it lists no folder, so
/// every remote folder change is refused (aMule-org #2172).
pub fn no_allowed_remote_dirs(dir: &Path) -> Option<std::path::PathBuf> {
    allowed_remote_dirs(dir)
        .is_empty()
        .then(|| dir.join(ALLOWED_REMOTE_DIRS))
}

/// Where the folders a remote client may share or point a category at
/// are listed, named in each refusal.
pub const ALLOWED_REMOTE_DIRS: &str = "allowed-remote-dirs.dat";

/// A password MD5 kept in hex, as the 16 bytes EC carries.
fn md5_bytes(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}
