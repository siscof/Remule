// SPDX-License-Identifier: GPL-2.0-or-later
//! GeoIP in the daemon: `geoip.mmdb` read as aMule reads it, and the
//! countries External Connections give.

use std::net::Ipv4Addr;

use remule_core::geoip::test_database;
use remule_ec::codes::*;

use crate::geoip::{read, TEST_DB};
use crate::tests::TempDir;

fn database() -> Vec<u8> {
    test_database(&[
        (Ipv4Addr::new(8, 8, 8, 0), 24, "US"),
        (Ipv4Addr::new(85, 0, 0, 0), 8, "DE"),
    ])
}

/// `CIP2Country::Enable`: read when on; none when off or missing; a
/// file that will not open is discarded; aMule 2.x's file is moved over.
#[test]
fn the_database_is_read_as_amule_reads_it() {
    let d = TempDir::new("geoip-read");
    assert!(read(&d.0, true).is_none(), "missing");
    std::fs::write(d.0.join("geoip.mmdb"), database()).unwrap();
    assert!(read(&d.0, false).is_none(), "off");
    let g = read(&d.0, true).unwrap();
    assert_eq!(g.country(Ipv4Addr::new(85, 1, 1, 1)).as_deref(), Some("DE"));

    std::fs::write(d.0.join("geoip.mmdb"), b"GeoIP.dat").unwrap();
    assert!(read(&d.0, true).is_none());
    assert!(!d.0.join("geoip.mmdb").exists(), "discarded");

    std::fs::write(d.0.join("GeoLite2-Country.mmdb"), database()).unwrap();
    assert!(read(&d.0, true).is_some());
    assert!(d.0.join("geoip.mmdb").exists(), "migrated");
    assert!(!d.0.join("GeoLite2-Country.mmdb").exists());
}

/// With GeoIP on, servers and peers carry their country's ISO code (empty
/// when unknown); off, no tag.
#[test]
fn servers_and_peers_carry_their_country() {
    use ed2k_formats::server_met::ServerInfo;
    let mut s = ServerInfo {
        ip: Some(Ipv4Addr::new(85, 2, 3, 4)),
        port: 4661,
        name: "srv".into(),
        ..Default::default()
    };
    let off = crate::ec_servers::server_tag(&s, false, 0, EC_DETAIL_FULL);
    assert!(!off.has(EC_TAG_SERVER_COUNTRY));

    TEST_DB.with(|t| *t.borrow_mut() = remule_core::geoip::GeoIp::open(database()).ok());
    let on = crate::ec_servers::server_tag(&s, false, 0, EC_DETAIL_FULL);
    assert_eq!(on.child_str(EC_TAG_SERVER_COUNTRY), "DE");
    s.ip = Some(Ipv4Addr::new(1, 1, 1, 1));
    let unknown = crate::ec_servers::server_tag(&s, false, 0, EC_DETAIL_FULL);
    assert!(unknown.has(EC_TAG_SERVER_COUNTRY), "told, even empty");
    assert_eq!(unknown.child_str(EC_TAG_SERVER_COUNTRY), "");
    assert_eq!(
        crate::geoip::country(Ipv4Addr::new(8, 8, 8, 8)).as_deref(),
        Some("US")
    );
    TEST_DB.with(|t| *t.borrow_mut() = None);
}
