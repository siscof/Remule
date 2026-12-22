// SPDX-License-Identifier: GPL-2.0-or-later
//! The punch schedule and port sweep (aMule-org's NAT_T_Protocol.md,
//! "Punch schedule and port sweep"; `PunchScheduleSet`, `NatPunch`).
//!
//! A punch is an empty `OP_HOLEPUNCH` to the endpoint a rendezvous gave.
//! It goes every 100 ms for the first 0.5 s, so the peer's first punch meets
//! an open mapping. Then, with nothing yet arrived from that address, one
//! port per 175 ms step: the given endpoint, then the step's port, last, so
//! that port is the open one until the next step (some mobile NATs keep
//! one port per remote address, the last one sent to). The steps are the
//! ports earlier records named first, then `given ± 16` nearest first,
//! under a budget: one sweep per address every five minutes, ten a minute
//! overall. Each datagram we send to a schedule's endpoint or known port
//! holds every schedule at that address for 1 s, so the port it went to
//! stays the open one while the answer comes back. A punch from the
//! schedule's endpoint, or from any port of an address with only this
//! schedule, ends it; it expires 30 s after it began.
//!
//! Pure: the caller passes the time, sends what [`PunchSet::due`] gives and
//! tells what arrived and what it sent.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// The steady punches: every 100 ms for 0.5 s.
pub const STEADY_EVERY: Duration = Duration::from_millis(100);
pub const STEADY_FOR: Duration = Duration::from_millis(500);
/// `kPortSweepStepMs`.
pub const STEP: Duration = Duration::from_millis(175);
/// `kPunchHoldMs`.
pub const HOLD: Duration = Duration::from_secs(1);
/// `NatPunch::kExpectedEndpointTtlMs`: a schedule lives as long as the
/// expected endpoint it came from.
pub const LIFETIME: Duration = Duration::from_secs(30);
/// The sweep's half-width (eMuleAI's window).
pub const SWEEP_WINDOW: u16 = 16;
/// `NatPunch::SweepBudget`: one sweep per address every five minutes...
pub const SWEEP_PER_ADDRESS: Duration = Duration::from_secs(5 * 60);
/// ...and ten a minute overall.
pub const SWEEPS_PER_MINUTE: usize = 10;

/// `NatPunch::SweptPorts`: `given ± 16`, nearest first, without the given
/// port and the known ones, within 1024..=65535.
pub fn swept_ports(given: u16, known: &[u16]) -> Vec<u16> {
    let mut v = Vec::new();
    for d in 1..=SWEEP_WINDOW {
        for p in [given.checked_add(d), given.checked_sub(d)]
            .into_iter()
            .flatten()
        {
            if p >= 1024 && !known.contains(&p) {
                v.push(p);
            }
        }
    }
    v
}

/// The sweep budget.
#[derive(Debug, Default)]
struct SweepBudget {
    by_address: HashMap<IpAddr, Instant>,
    recent: VecDeque<Instant>,
}

impl SweepBudget {
    fn take(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.by_address
            .retain(|_, t| now.duration_since(*t) < SWEEP_PER_ADDRESS);
        while self
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.recent.pop_front();
        }
        if self.by_address.contains_key(&ip) || self.recent.len() >= SWEEPS_PER_MINUTE {
            return false;
        }
        self.by_address.insert(ip, now);
        self.recent.push_back(now);
        true
    }
}

/// Whose sweep budget a schedule spends, if it sweeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sweep {
    /// The server paths' (the hole punch, the NAT callback).
    #[default]
    Server,
    /// The Kad buddy rendezvous's own (its requests can be forged).
    Kad,
    /// None: the direct path's request came from the requester's mapping
    /// itself (`SweepsPorts`).
    Off,
    /// An IPv6 endpoint's burst: five punches 100 ms apart and nothing
    /// more (IPv6 has no port remapping to sweep).
    Burst,
}

/// At most this many IPv6 bursts run; a new one drops the oldest.
pub const MAX_BURSTS: usize = 8;

#[derive(Debug)]
struct Schedule {
    sweep: Sweep,
    started: Instant,
    /// Steady punches sent.
    steady: u32,
    /// The ports the steps go to, not yet stepped; asked of the budget at
    /// the first step (`None` until then).
    steps: Option<VecDeque<u16>>,
    known: Vec<u16>,
    next_step: Instant,
    /// The last punch, to the given endpoint, sent: nothing more to send.
    done: bool,
}

/// The schedules running, one per endpoint.
#[derive(Debug, Default)]
pub struct PunchSet {
    schedules: HashMap<SocketAddr, Schedule>,
    budget: SweepBudget,
    kad_budget: SweepBudget,
    /// No schedule at this address sends to another port before then.
    holds: HashMap<IpAddr, Instant>,
}

impl PunchSet {
    /// `StartPunchSchedule`: punch `endpoint`, whose address earlier
    /// records named at `known` ports too (stepped first, newest first,
    /// without budget). A schedule for the same endpoint restarts.
    pub fn start(&mut self, endpoint: SocketAddr, known: Vec<u16>, now: Instant) {
        self.start_with(endpoint, known, Sweep::Server, now);
    }

    /// [`PunchSet::start`], sweeping under `sweep`'s budget, or not at all.
    pub fn start_with(
        &mut self,
        endpoint: SocketAddr,
        known: Vec<u16>,
        sweep: Sweep,
        now: Instant,
    ) {
        let known: Vec<u16> = known
            .into_iter()
            .filter(|p| *p != endpoint.port())
            .collect();
        self.schedules.insert(
            endpoint,
            Schedule {
                sweep,
                started: now,
                steady: 0,
                steps: None,
                known,
                next_step: now + STEADY_FOR,
                done: false,
            },
        );
    }

    /// An IPv6 endpoint's burst ([`Sweep::Burst`]): a second one for the
    /// endpoint replaces it, and at most [`MAX_BURSTS`] run.
    pub fn start_burst(&mut self, endpoint: SocketAddr, now: Instant) {
        self.schedules.remove(&endpoint);
        let bursts: Vec<(SocketAddr, Instant)> = self
            .schedules
            .iter()
            .filter(|(_, s)| s.sweep == Sweep::Burst)
            .map(|(e, s)| (*e, s.started))
            .collect();
        if bursts.len() >= MAX_BURSTS {
            if let Some((oldest, _)) = bursts.iter().min_by_key(|(_, t)| *t) {
                self.schedules.remove(oldest);
            }
        }
        self.start_with(endpoint, Vec::new(), Sweep::Burst, now);
    }

    /// Keep only the schedules `keep` says (a new server session ends the
    /// server paths' schedules, not the Kad paths').
    pub fn retain(&mut self, keep: impl Fn(SocketAddr) -> bool) {
        self.schedules.retain(|ep, _| keep(*ep));
    }

    /// Whether a schedule runs for `endpoint` (started, not stopped, and
    /// within its lifetime, whether or not [`PunchSet::due`] pruned it).
    pub fn runs(&self, endpoint: SocketAddr, now: Instant) -> bool {
        self.schedules
            .get(&endpoint)
            .is_some_and(|s| now.duration_since(s.started) < LIFETIME)
    }

    fn held(&self, ip: IpAddr, now: Instant) -> bool {
        self.holds.get(&ip).is_some_and(|t| *t > now)
    }

    /// The punches to send now, in order.
    pub fn due(&mut self, now: Instant) -> Vec<SocketAddr> {
        self.schedules
            .retain(|_, s| now.duration_since(s.started) < LIFETIME);
        self.holds.retain(|_, t| *t > now);
        let mut out = Vec::new();
        let endpoints: Vec<SocketAddr> = self.schedules.keys().copied().collect();
        for ep in endpoints {
            let held = self.held(ep.ip(), now);
            let s = self.schedules.get_mut(&ep).unwrap();
            if s.done {
                continue;
            }
            // The steady punches, due at 0, 100, ... 400 ms.
            while s.steady < 5 && now >= s.started + STEADY_EVERY * s.steady {
                s.steady += 1;
                out.push(ep);
            }
            if s.sweep == Sweep::Burst {
                s.done = s.steady >= 5;
                continue;
            }
            if now < s.next_step {
                continue;
            }
            if s.steps.is_none() {
                let mut steps: VecDeque<u16> = s.known.iter().copied().collect();
                let sweep = swept_ports(ep.port(), &s.known);
                let granted = match s.sweep {
                    Sweep::Server => self.budget.take(ep.ip(), now),
                    Sweep::Kad => self.kad_budget.take(ep.ip(), now),
                    Sweep::Off | Sweep::Burst => false,
                };
                if granted {
                    steps.extend(sweep);
                } else if s.sweep != Sweep::Off {
                    // Refused: the given endpoint alone, once a step, as
                    // long as the sweep would have lasted.
                    steps.extend(std::iter::repeat_n(0, sweep.len()));
                }
                s.steps = Some(steps);
            }
            let steps = s.steps.as_mut().unwrap();
            // A hold keeps the port sent to open: no other port meanwhile,
            // the endpoint's own punch going on.
            if held {
                out.push(ep);
                s.next_step = now + STEP;
                continue;
            }
            match steps.pop_front() {
                Some(port) => {
                    out.push(ep);
                    if port != 0 {
                        out.push(SocketAddr::new(ep.ip(), port));
                    }
                    s.next_step = now + STEP;
                }
                None => {
                    // The last punch goes to the given endpoint, so its
                    // port is the one left open.
                    out.push(ep);
                    s.done = true;
                }
            }
        }
        out
    }

    /// When [`PunchSet::due`] next has something.
    pub fn next_due(&self) -> Option<Instant> {
        self.schedules
            .values()
            .filter(|s| !s.done)
            .map(|s| {
                if s.steady < 5 {
                    s.started + STEADY_EVERY * s.steady
                } else {
                    s.next_step
                }
            })
            .min()
    }

    /// A datagram we sent to `to` (a uTP datagram of a punch dial, say):
    /// when it is a schedule's endpoint or known port, every schedule at
    /// that address holds for [`HOLD`].
    pub fn sent_to(&mut self, to: SocketAddr, now: Instant) {
        let names = self.schedules.iter().any(|(ep, s)| {
            ep.ip() == to.ip() && (ep.port() == to.port() || s.known.contains(&to.port()))
        });
        if names {
            self.holds.insert(to.ip(), now + HOLD);
        }
    }

    /// `HandleHolePunch`: a punch from `from`. The schedule it ends: the
    /// one for that endpoint, or the only one at its address (the peer's
    /// NAT moved the port). `None` when it matches none.
    pub fn punched_from(&mut self, from: SocketAddr) -> Option<SocketAddr> {
        if self.schedules.remove(&from).is_some() {
            return Some(from);
        }
        let mut at: Vec<SocketAddr> = self
            .schedules
            .keys()
            .filter(|ep| ep.ip() == from.ip())
            .copied()
            .collect();
        if at.len() == 1 {
            let ep = at.pop().unwrap();
            self.schedules.remove(&ep);
            return Some(ep);
        }
        None
    }

    /// End the schedule for `endpoint` (the peer's stream came, its hello).
    pub fn stop(&mut self, endpoint: SocketAddr) {
        self.schedules.remove(&endpoint);
    }

    /// A new server session: every schedule dropped.
    pub fn clear(&mut self) {
        self.schedules.clear();
        self.holds.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 2], port))
    }

    /// Everything a schedule sends, step by step, 5 ms at a time.
    fn run(set: &mut PunchSet, t0: Instant, until: Duration) -> Vec<(u128, SocketAddr)> {
        let mut out = Vec::new();
        let mut t = Duration::ZERO;
        while t <= until {
            for to in set.due(t0 + t) {
                out.push((t.as_millis(), to));
            }
            t += Duration::from_millis(5);
        }
        out
    }

    #[test]
    fn the_sweep_goes_nearest_first_within_the_port_range() {
        assert_eq!(&swept_ports(5000, &[])[..4], &[5001, 4999, 5002, 4998]);
        assert_eq!(swept_ports(5000, &[]).len(), 32);
        assert!(!swept_ports(5000, &[5001]).contains(&5001));
        let low = swept_ports(1030, &[]);
        assert!(low.iter().all(|p| *p >= 1024));
        assert_eq!(
            swept_ports(65530, &[])
                .iter()
                .filter(|p| **p > 65530)
                .count(),
            5
        );
    }

    /// Five steady punches in the first 0.5 s; then known ports, then the
    /// sweep, each step the endpoint then its port; the last punch to the
    /// endpoint; nothing after.
    #[test]
    fn a_schedule_punches_steadily_then_sweeps() {
        let t0 = Instant::now();
        let mut s = PunchSet::default();
        s.start(ep(5000), vec![6000, 5000], t0);
        let sent = run(&mut s, t0, Duration::from_secs(10));
        let steady: Vec<_> = sent.iter().take(5).collect();
        assert!(steady.iter().all(|(_, to)| *to == ep(5000)));
        assert_eq!(
            steady.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            [0, 100, 200, 300, 400]
        );
        // The first step at 0.5 s: the endpoint, then the known port.
        assert_eq!(sent[5], (500, ep(5000)));
        assert_eq!(sent[6], (500, ep(6000)));
        // Then the sweep, nearest first, 175 ms apart.
        assert_eq!(sent[7], (675, ep(5000)));
        assert_eq!(sent[8], (675, ep(5001)));
        assert_eq!(sent[10], (850, ep(4999)));
        // 1 known + 32 swept steps, each two punches, then the last.
        assert_eq!(sent.len(), 5 + 33 * 2 + 1);
        assert_eq!(sent.last().unwrap().1, ep(5000));
        assert!(s.next_due().is_none());
    }

    /// A second sweep of the same address within five minutes is refused:
    /// the schedule then punches the endpoint alone each step.
    #[test]
    fn the_sweep_budget_refuses_a_second_scan_of_an_address() {
        let t0 = Instant::now();
        let mut s = PunchSet::default();
        s.start(ep(5000), vec![], t0);
        run(&mut s, t0, Duration::from_secs(10));
        let t1 = t0 + Duration::from_secs(11);
        s.start(ep(5000), vec![], t1);
        let sent = run(&mut s, t1, Duration::from_secs(10));
        assert!(sent.iter().all(|(_, to)| *to == ep(5000)));
        assert_eq!(sent.len(), 5 + 32 + 1);
        // Ten sweeps a minute overall.
        let mut b = SweepBudget::default();
        for i in 0..10u8 {
            assert!(b.take(IpAddr::from([198, 51, 100, i]), t0));
        }
        assert!(!b.take(IpAddr::from([198, 51, 100, 99]), t0));
        assert!(b.take(
            IpAddr::from([198, 51, 100, 99]),
            t0 + Duration::from_secs(61)
        ));
    }

    /// A datagram to the endpoint holds the sweep for 1 s: only the
    /// endpoint is punched meanwhile.
    #[test]
    fn a_datagram_sent_holds_the_sweep() {
        let t0 = Instant::now();
        let mut s = PunchSet::default();
        s.start(ep(5000), vec![], t0);
        run(&mut s, t0, Duration::from_millis(600));
        s.sent_to(ep(5000), t0 + Duration::from_millis(600));
        let mut held = Vec::new();
        let mut t = Duration::from_millis(600);
        while t < Duration::from_millis(1600) {
            held.extend(s.due(t0 + t));
            t += Duration::from_millis(5);
        }
        assert!(!held.is_empty());
        assert!(held.iter().all(|to| *to == ep(5000)));
        // A datagram to a port no schedule names holds nothing.
        s.sent_to(ep(9999), t0);
        assert!(!s.held(ep(9999).ip(), t0 + Duration::from_secs(5)));
    }

    /// A punch from the endpoint ends its schedule; from another port, only
    /// when the address has one schedule; a schedule expires after 30 s.
    #[test]
    fn punches_end_schedules_and_schedules_expire() {
        let t0 = Instant::now();
        let mut s = PunchSet::default();
        s.start(ep(5000), vec![], t0);
        assert_eq!(
            s.punched_from(ep(5003)),
            Some(ep(5000)),
            "the NAT moved its port"
        );
        assert!(!s.runs(ep(5000), t0));
        s.start(ep(5000), vec![], t0);
        s.start(ep(6000), vec![], t0);
        assert_eq!(s.punched_from(ep(5003)), None, "two at that address");
        assert_eq!(s.punched_from(ep(6000)), Some(ep(6000)));
        assert!(s.due(t0 + LIFETIME).is_empty());
        assert!(!s.runs(ep(5000), t0));
    }

    /// A schedule that does not sweep sends its steady punches and its
    /// known ports, nothing swept; the Kad budget is apart from the
    /// server paths'.
    #[test]
    fn sweeps_by_their_own_budget_or_none() {
        let t0 = Instant::now();
        let mut s = PunchSet::default();
        s.start_with(ep(5000), vec![], Sweep::Off, t0);
        let mut sent = Vec::new();
        let mut t = t0;
        while t < t0 + LIFETIME {
            sent.extend(s.due(t));
            t += Duration::from_millis(25);
        }
        assert!(sent.iter().all(|a| *a == ep(5000)), "{sent:?}");
        assert_eq!(sent.len(), 6, "five steady and the last");
        let mut s = PunchSet::default();
        s.start(ep(6000), vec![], t0);
        s.start_with(SocketAddr::new(ep(6000).ip(), 7000), vec![], Sweep::Kad, t0);
        let mut ports = std::collections::HashSet::new();
        let mut t = t0;
        while t < t0 + LIFETIME {
            ports.extend(s.due(t).into_iter().map(|a| a.port()));
            t += Duration::from_millis(25);
        }
        assert!(
            ports.contains(&6001) && ports.contains(&7001),
            "both swept: separate budgets"
        );
    }

    /// An IPv6 burst: five punches 100 ms apart, nothing swept, nothing
    /// after; at most eight run.
    #[test]
    fn an_ipv6_burst() {
        let t0 = Instant::now();
        let v6 = |n: u16| -> SocketAddr { format!("[2001:db8::1]:{n}").parse().unwrap() };
        let mut s = PunchSet::default();
        s.start_burst(v6(4672), t0);
        let mut sent = Vec::new();
        let mut t = t0;
        while t < t0 + LIFETIME {
            sent.extend(s.due(t));
            t += Duration::from_millis(25);
        }
        assert_eq!(sent, vec![v6(4672); 5]);
        let mut s = PunchSet::default();
        for i in 0..10 {
            s.start_burst(v6(5000 + i), t0 + Duration::from_millis(i.into()));
        }
        assert!(
            !s.runs(v6(5000), t0) && !s.runs(v6(5001), t0),
            "the oldest dropped"
        );
        assert!(s.runs(v6(5009), t0 + Duration::from_millis(9)));
    }
}
