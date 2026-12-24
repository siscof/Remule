// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use rand::SeedableRng;

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn rng() -> rand::rngs::StdRng {
    rand::rngs::StdRng::seed_from_u64(7)
}

fn request() -> Request {
    Request {
        nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        client: ip("2a00:db8::5"),
        suggested: ip("2a00:db8::5"),
        port: 4662,
        suggested_port: 4662,
        lifetime: 3600,
        prefer_failure: false,
        proto: Proto::Tcp,
    }
}

/// A MAP response to `r`: `result`, `lifetime`, and the mapping it names.
fn response(r: &Request, result: u8, lifetime: u32, port: u16, ext: Ipv6Addr) -> Vec<u8> {
    let mut p = vec![2, 0x81, 0, result];
    p.extend_from_slice(&lifetime.to_be_bytes());
    p.extend_from_slice(&77u32.to_be_bytes());
    p.extend_from_slice(&[0; 12]);
    p.extend_from_slice(&r.nonce);
    p.extend_from_slice(&[r.proto.number(), 0, 0, 0]);
    p.extend_from_slice(&r.port.to_be_bytes());
    p.extend_from_slice(&port.to_be_bytes());
    p.extend_from_slice(&ext.octets());
    p
}

#[test]
fn a_map_request_is_laid_out_as_rfc_6887_says() {
    let r = request();
    let p = encode_map_request(&r).unwrap();
    assert_eq!(p.len(), 60);
    assert_eq!(&p[..4], &[2, 1, 0, 0]);
    assert_eq!(be32(&p, 4), 3600);
    assert_eq!(&p[8..24], &r.client.octets());
    assert_eq!(&p[24..36], &r.nonce);
    assert_eq!(&p[36..40], &[6, 0, 0, 0]);
    assert_eq!(be16(&p, 40), 4662);
    assert_eq!(be16(&p, 42), 4662);
    assert_eq!(&p[44..60], &r.suggested.octets());
    // PREFER_FAILURE goes as an empty option.
    let pf = Request {
        prefer_failure: true,
        proto: Proto::Udp,
        ..r.clone()
    };
    let p = encode_map_request(&pf).unwrap();
    assert_eq!(&p[60..], &[2, 0, 0, 0]);
    assert_eq!(p[36], 17);
    // None without a port, nor for an IPv4-mapped client.
    assert_eq!(
        encode_map_request(&Request {
            port: 0,
            ..r.clone()
        }),
        None
    );
    assert_eq!(
        encode_map_request(&Request {
            client: ip("::ffff:10.0.0.1"),
            ..r.clone()
        }),
        None
    );
    assert_eq!(
        encode_map_request(&Request {
            prefer_failure: true,
            suggested_port: 0,
            ..r
        }),
        None
    );
}

#[test]
fn only_the_answer_to_our_request_is_read() {
    let r = request();
    let ok = response(&r, 0, 1200, 4662, r.suggested);
    let got = decode_map_response(&ok, &r).unwrap();
    assert_eq!(got.result, 0);
    assert_eq!(got.epoch, 77);
    assert_eq!(
        got.mapping,
        Some(Mapping {
            lifetime: 1200,
            external_port: 4662,
            external: r.suggested
        })
    );
    // A refusal carries no mapping.
    let no = response(&r, 8, 30, 0, Ipv6Addr::UNSPECIFIED);
    assert_eq!(decode_map_response(&no, &r).unwrap().mapping, None);
    // Another nonce, protocol, port or opcode; short; a request.
    for (at, v) in [(24usize, 0xffu8), (36, 17), (41, 0), (1, 0x82), (0, 1)] {
        let mut p = ok.clone();
        p[at] = v;
        assert_eq!(decode_map_response(&p, &r), None, "byte {at}");
    }
    assert_eq!(decode_map_response(&ok[..59], &r), None);
    // Options: an optional one passes, a mandatory unknown or a
    // PREFER_FAILURE not asked for does not, nor a truncated one.
    let mut p = ok.clone();
    p.extend_from_slice(&[0x81, 0, 0, 2, 9, 9, 0, 0]);
    assert!(decode_map_response(&p, &r).is_some());
    for opt in [&[0x01, 0, 0, 0][..], &[2, 0, 0, 0], &[0x81, 0, 0, 8, 1]] {
        let mut p = ok.clone();
        p.extend_from_slice(opt);
        assert_eq!(decode_map_response(&p, &r), None, "{opt:?}");
    }
    // With PREFER_FAILURE, a grant elsewhere is no answer.
    let pf = Request {
        prefer_failure: true,
        ..r.clone()
    };
    let mut p = response(&pf, 0, 1200, 4663, pf.suggested);
    p.extend_from_slice(&[2, 0, 0, 0]);
    assert_eq!(decode_map_response(&p, &pf), None);
}

/// The request a lease sent.
fn sent(out: &[Vec<u8>]) -> Request {
    assert_eq!(out.len(), 1);
    let p = &out[0];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&p[24..36]);
    let mut a = [0u8; 16];
    a.copy_from_slice(&p[44..60]);
    Request {
        nonce,
        client: ip("2a00:db8::5"),
        suggested: Ipv6Addr::from(a),
        port: be16(p, 40),
        suggested_port: be16(p, 42),
        lifetime: be32(p, 4),
        prefer_failure: false,
        proto: if p[36] == 6 { Proto::Tcp } else { Proto::Udp },
    }
}

#[test]
fn a_lease_is_granted_renewed_and_deleted() {
    let (me, t0, mut rng) = (ip("2a00:db8::5"), Instant::now(), rng());
    let mut l = Lease::new(me, Proto::Tcp);
    let r = sent(&l.apply(4662, me, t0, &mut rng));
    assert_eq!((r.port, r.suggested, r.lifetime), (4662, me, 3600));
    // The same mapping again asks nothing.
    assert!(l.apply(4662, me, t0, &mut rng).is_empty());
    assert_eq!(l.snapshot(t0), Snapshot::default());
    // Granted for 1200 s: renewed at 50 to 62.5% of it.
    assert!(l
        .datagram(&response(&r, 0, 1200, 4662, me), t0, &mut rng)
        .is_empty());
    assert_eq!(
        l.snapshot(t0),
        Snapshot {
            active: true,
            failed: false
        }
    );
    let at = l.next().unwrap() - t0;
    assert!(
        at >= Duration::from_secs(600) && at <= Duration::from_secs(750),
        "{at:?}"
    );
    assert!(l.tick(t0 + Duration::from_secs(599), &mut rng).is_empty());
    let again = sent(&l.tick(t0 + at, &mut rng));
    assert_eq!(again.nonce, r.nonce);
    // Expired unrenewed: no longer active.
    assert!(!l.snapshot(t0 + Duration::from_secs(1200)).active);
    // Stopped: deleted with lifetime 0.
    let del = sent(&l.stop(true));
    assert_eq!((del.lifetime, del.nonce), (0, r.nonce));
    assert!(l.stop(true).is_empty());
}

#[test]
fn a_refusal_is_waited_out_and_silence_resent() {
    let (me, t0, mut rng) = (ip("2a00:db8::5"), Instant::now(), rng());
    let mut l = Lease::new(me, Proto::Udp);
    let r = sent(&l.apply(4672, me, t0, &mut rng));
    // Unanswered: again after about 3 s, but never under 4; then 6, 12...
    let first = l.next().unwrap() - t0;
    assert_eq!(first, Duration::from_secs(4));
    let t1 = t0 + first;
    sent(&l.tick(t1, &mut rng));
    let second = l.next().unwrap() - t1;
    assert!(second >= Duration::from_millis(5400) && second <= Duration::from_millis(6600));
    // Twice unanswered: failed.
    assert!(l.snapshot(t1).failed);
    // Refused for 120 s: asked again then.
    assert!(l
        .datagram(
            &response(&r, 2, 120, 0, Ipv6Addr::UNSPECIFIED),
            t1,
            &mut rng
        )
        .is_empty());
    assert_eq!(l.next(), Some(t1 + Duration::from_secs(120)));
    assert!(l.snapshot(t1).failed);
    // A refusal without a lifetime: 30 s.
    l.datagram(&response(&r, 2, 0, 0, Ipv6Addr::UNSPECIFIED), t1, &mut rng);
    assert_eq!(l.next(), Some(t1 + Duration::from_secs(30)));
    // A grant elsewhere is deleted and asked again.
    let out = l.datagram(&response(&r, 0, 1200, 9999, me), t1, &mut rng);
    assert_eq!(sent(&out).lifetime, 0);
    assert!(!l.snapshot(t1).active && l.snapshot(t1).failed);
    // A grant with no lifetime, or another's answer, is nothing.
    let mut other = r.clone();
    other.nonce[0] ^= 1;
    for p in [
        response(&r, 0, 0, 4672, me),
        response(&other, 0, 1200, 4672, me),
    ] {
        assert!(l.datagram(&p, t1, &mut rng).is_empty());
    }
    // Another address than ours is not asked for.
    let mut l = Lease::new(me, Proto::Tcp);
    assert!(l.apply(4662, ip("2a00:db8::6"), t0, &mut rng).is_empty());
}

fn router(_: Ipv6Addr) -> Option<SocketAddrV6> {
    Some(SocketAddrV6::new(ip("fe80::1"), 5351, 0, 2))
}

fn other_router(_: Ipv6Addr) -> Option<SocketAddrV6> {
    Some(SocketAddrV6::new(ip("fe80::2"), 5351, 0, 2))
}

fn no_router(_: Ipv6Addr) -> Option<SocketAddrV6> {
    None
}

fn sends(acts: &[Act]) -> Vec<Vec<u8>> {
    acts.iter()
        .filter_map(|a| match a {
            Act::Send(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn the_manager_follows_the_target_and_its_router() {
    let (me, t0, mut rng) = (ip("2a00:db8::5"), Instant::now(), rng());
    let mut m = Manager::new(Proto::Tcp);
    assert!(m.step(t0, router, &mut rng).is_empty());
    // No router: failed, looked for again at the pass.
    m.set(Want::Target(me, 4662));
    assert!(m.step(t0, no_router, &mut rng).is_empty());
    assert!(m.snapshot(t0).failed);
    assert_eq!(m.next(), Some(t0 + PASS));
    // Found: a socket to it, and the request.
    let t1 = t0 + PASS;
    let acts = m.step(t1, router, &mut rng);
    assert_eq!(acts[0], Act::Open(me, router(me).unwrap()));
    let r = sent(&sends(&acts));
    assert_eq!(r.port, 4662);
    m.datagram(&response(&r, 0, 3600, 4662, me), t1, &mut rng);
    assert!(m.snapshot(t1).active);
    // The same target asks nothing until the pass.
    m.set(Want::Target(me, 4662));
    assert!(m.step(t1, router, &mut rng).is_empty());
    // At the pass, another router: deleted at the old one, asked at the new.
    let t2 = t1 + PASS;
    let acts = m.step(t2, other_router, &mut rng);
    assert_eq!(sent(&sends(&acts[..2])).lifetime, 0);
    assert_eq!(acts[1], Act::Close);
    assert_eq!(acts[2], Act::Open(me, other_router(me).unwrap()));
    assert_eq!(sent(&sends(&acts[3..])).lifetime, 3600);
    // Another port: the old one deleted.
    m.set(Want::Target(me, 4663));
    let acts = m.step(t2, other_router, &mut rng);
    let s = sends(&acts);
    assert_eq!((be32(&s[0], 4), be16(&s[0], 40)), (0, 4662));
    assert_eq!((be32(&s[1], 4), be16(&s[1], 40)), (3600, 4663));
    // IGD2 holds it: given up without a delete.
    m.set(Want::StandBy);
    assert_eq!(m.step(t2, other_router, &mut rng), [Act::Close]);
    assert_eq!(m.snapshot(t2), Snapshot::default());
    assert_eq!(m.next(), None);
    // Closed while held: deleted.
    m.set(Want::Target(me, 4663));
    m.step(t2, router, &mut rng);
    m.set(Want::Close);
    let acts = m.step(t2, router, &mut rng);
    assert_eq!(sent(&sends(&acts)).lifetime, 0);
    // Stopped while held: deleted too.
    m.set(Want::Target(me, 4663));
    m.step(t2, router, &mut rng);
    assert_eq!(sent(&sends(&m.stop())).lifetime, 0);
    // No socket: failed, and opened again at the pass.
    m.set(Want::Target(me, 4663));
    m.step(t2, router, &mut rng);
    m.dead();
    assert!(m.snapshot(t2).failed);
    let acts = m.step(t2 + PASS, router, &mut rng);
    assert_eq!(
        acts,
        [
            Act::Close,
            Act::Open(me, router(me).unwrap()),
            acts[2].clone()
        ]
    );
    // Nothing for a target that is no address.
    let mut m = Manager::new(Proto::Udp);
    m.set(Want::Target(Ipv6Addr::UNSPECIFIED, 4672));
    m.set(Want::Target(me, 0));
    assert!(m.step(t0, router, &mut rng).is_empty());
    assert!(!m.snapshot(t0).failed);
}

#[test]
fn one_owner_per_pinhole() {
    let (none, active, failed) = (
        Snapshot::default(),
        Snapshot {
            active: true,
            failed: false,
        },
        Snapshot {
            active: false,
            failed: true,
        },
    );
    assert_eq!(route(false, active, true, true), Route::Close);
    // A PCP lease owns it, even when IGD2 holds one too.
    assert_eq!(route(true, active, true, true), Route::Pcp);
    // Else IGD2's, and PCP stands by.
    assert_eq!(route(true, none, true, true), Route::Igd2);
    assert_eq!(route(true, failed, true, true), Route::Igd2);
    // Else PCP first; IGD2 once PCP failed.
    assert_eq!(route(true, none, true, false), Route::Pcp);
    assert_eq!(route(true, failed, true, false), Route::Igd2Fallback);
    assert_eq!(route(true, failed, false, false), Route::Pcp);
}

/// The PCP router the driver test talks to, on `[::1]`.
static ROUTER: std::sync::OnceLock<SocketAddrV6> = std::sync::OnceLock::new();

fn test_router(_: Ipv6Addr) -> Option<SocketAddrV6> {
    ROUTER.get().copied()
}

/// The driver over a real socket: the request reaches the router, its
/// grant makes the lease active, and stopping deletes it there.
#[tokio::test]
async fn the_driver_maps_and_deletes_at_the_router() {
    let Ok(router) = tokio::net::UdpSocket::bind("[::1]:0").await else {
        return; // no IPv6 loopback here
    };
    let SocketAddr::V6(at) = router.local_addr().unwrap() else {
        unreachable!()
    };
    ROUTER.set(at).unwrap();
    let me = Ipv6Addr::LOCALHOST;
    let pcp = Pcp::start_with(Proto::Tcp, test_router);
    pcp.set(Want::Target(me, 4662));
    let mut buf = [0u8; 1100];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), router.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let mut r = sent(&[buf[..n].to_vec()]);
    r.client = me;
    assert_eq!((r.port, r.suggested, r.lifetime), (4662, me, 3600));
    router
        .send_to(&response(&r, 0, 3600, 4662, me), from)
        .await
        .unwrap();
    let granted = async {
        while !pcp.snapshot().active {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), granted)
        .await
        .unwrap();
    pcp.stop().await;
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), router.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let del = sent(&[buf[..n].to_vec()]);
    assert_eq!((del.lifetime, del.nonce, del.port), (0, r.nonce, 4662));
}
