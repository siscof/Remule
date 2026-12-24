// SPDX-License-Identifier: GPL-2.0-or-later
//! The upload queue (`CUploadQueue`, UploadQueue.cpp, and the score of
//! `CUpDownClient::CalculateScoreInternal`), without IO.
//!
//! Peers that ask for a file wait in the queue; each gets a score: the
//! seconds it has waited, times its credit ratio, times a factor for the
//! file's upload priority. Whenever a slot is free (at most one new slot a
//! second) the best peer that can be reached gets it. With every slot
//! taken, a slot is given back after an hour or 10 MB, so others get their
//! turn, but only when someone is waiting.
//!
//! Peers are named by user hash, which outlives connections: a peer keeps
//! its place across reconnects. The application tells the queue who is
//! connected and turns its [`QueueAction`]s into packets
//! ([`UploadSession::accept`](ed2k_peer::upload::UploadSession::accept),
//! [`UploadSession::end_slot`](ed2k_peer::upload::UploadSession::end_slot)).

use ed2k_types::ip::rate_limit_scope;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ed2k_formats::known_met::priority;
use ed2k_types::ed2k::{MAX_PURGEQUEUETIME, MAX_UP_CLIENTS_ALLOWED, MIN_UP_CLIENTS_ALLOWED};
use ed2k_types::Md4Hash;

/// Settings (`amule.conf`).
#[derive(Debug, Clone)]
pub struct UploadConfig {
    /// `MaxUpload`, KiB/s; 0 for no limit.
    pub max_upload_kbps: u32,
    /// `SlotAllocation`: KiB/s each slot should get.
    pub slot_allocation_kbps: u32,
    /// `QueueSizePref` × 100: peers kept waiting.
    pub queue_size: usize,
    /// A slot is given back after this long...
    pub slot_time: Duration,
    /// ...or this much data, when others wait.
    pub slot_bytes: u64,
    /// A waiting peer that has not asked again for this long is dropped.
    pub purge_after: Duration,
    /// `ExtraUploadSlots`: more slots open while the upload stays below
    /// the limit ([`UploadQueue::slot_ceiling`]).
    pub extra_slots: bool,
}

impl Default for UploadConfig {
    fn default() -> Self {
        UploadConfig {
            max_upload_kbps: 0,
            slot_allocation_kbps: 10,
            queue_size: 5000,
            slot_time: Duration::from_secs(3600),
            slot_bytes: 10 * 1024 * 1024,
            purge_after: MAX_PURGEQUEUETIME,
            extra_slots: false,
        }
    }
}

/// A LowID asked to connect counts as on its way this long.
pub const CONNECT_ASK_FLIGHT: Duration = Duration::from_secs(30);
/// The LowIDs asked to connect on their way at once: the slot that freed
/// and the LowID alternation slot, so an all-LowID queue sends no burst.
pub const CONNECT_ASKS_IN_FLIGHT: usize = 2;

/// A peer asking for an upload.
#[derive(Debug, Clone, PartialEq)]
pub struct Asker {
    pub user_hash: Md4Hash,
    pub ip: IpAddr,
    /// It cannot be called back (`HasLowID`).
    pub low_id: bool,
    /// Its credit ratio, 1 to 10 (`GetScoreRatio`).
    pub score_ratio: f32,
    /// An eMule of version 0.19 or older (`m_byEmuleVersion <= 0x19`):
    /// half the score.
    pub old_emule: bool,
    /// Its client UDP port from its hello (0: none), where its UDP reasks
    /// come from.
    pub udp_port: u16,
    /// Its UDP version (`CT_EMULE_MISCOPTIONS1`): how its reasks and our
    /// answers are laid out.
    pub udp_version: u8,
    /// Answer it obfuscated (`ShouldReceiveCryptUDPPackets`).
    pub crypt_udp: bool,
    /// Its last hello: who it is, kept while it waits away from us (aMule
    /// keeps the client object of a peer on the queue).
    pub hello: Option<ed2k_peer::Hello>,
    /// The friend we gave the friend slot (`GetFriendSlot`): first in
    /// line (a HighID), not held to the slots per address, never kicked.
    pub friend_slot: bool,
}

/// What the queue makes of a UDP reask (`OP_REASKFILEPING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpReask {
    /// A waiting peer asking about the file it waits for: it has asked
    /// again, and waits at `rank`.
    Waiting {
        user: Md4Hash,
        rank: u16,
        udp_version: u8,
        crypt_udp: bool,
    },
    /// A waiting peer asking about another file: no answer.
    OtherFile { user: Md4Hash, crypt_udp: bool },
    /// Nobody waits from there; `queue_full` when the queue has fewer than
    /// 50 places left (then `OP_QUEUEFULL`, else no answer).
    Unknown { queue_full: bool },
    /// Several wait from that IP, none on that port: no answer (aMule
    /// waits for a TCP reask).
    Ambiguous,
}

/// The answer to an upload request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Give it a slot now (`OP_ACCEPTUPLOADREQ`).
    Slot,
    /// It waits at this place (`OP_QUEUERANKING`).
    Queued(u16),
    /// Not taken: the queue is full, or its address has enough waiting.
    Refused,
}

/// Something for the application to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueAction {
    /// The peer is connected and has a slot: send the accept.
    GiveSlot(Md4Hash),
    /// The peer has a slot but is not connected: connect to it, then accept.
    CallBack(Md4Hash),
    /// A LowID's turn came while it is away: ask it to connect now rather
    /// than wait for its next request (aMule-org #2368); it gets the slot
    /// when it does.
    AskToConnect(Md4Hash),
    /// Its slot is over (`SendOutOfPartReqsAndAddToWaitingQueue`): send
    /// `OP_OUTOFPARTREQS`; it waits again.
    TakeSlot(Md4Hash),
}

#[derive(Debug, Clone)]
struct Waiting {
    asker: Asker,
    file: Md4Hash,
    priority: u32,
    auto_priority: bool,
    wait_start: Instant,
    last_request: Instant,
    connected: bool,
    /// A LowID at the top: it gets a slot when it next connects
    /// (`m_bAddNextConnect`).
    add_next_connect: bool,
    /// Asked to connect since its last request ([`QueueAction::AskToConnect`]):
    /// once between two of its requests.
    asked_to_connect: bool,
}

#[derive(Debug, Clone)]
struct Slot {
    asker: Asker,
    file: Md4Hash,
    priority: u32,
    started: Instant,
    sent: u64,
}

/// An upload slot, as the queue holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotView {
    pub user_hash: Md4Hash,
    pub ip: IpAddr,
    pub file: Md4Hash,
    pub started: Instant,
    /// Bytes sent this session (`GetSessionUp`).
    pub sent: u64,
}

/// A peer waiting in the queue (`GetWaitingList`).
#[derive(Debug, Clone, PartialEq)]
pub struct WaitingView {
    pub user_hash: Md4Hash,
    pub ip: IpAddr,
    /// The file it waits for.
    pub file: Md4Hash,
    pub wait_start: Instant,
    /// Its last hello.
    pub hello: Option<ed2k_peer::Hello>,
    /// Its place, 1 first, as of the last sort
    /// (`GetUploadQueueWaitingPosition`), and its score now (`GetScore`).
    pub rank: u16,
    pub score: u32,
}

/// How the upload slots ended, for the statistics (`theStats::
/// AddSuccessfulUpload`, `AddFailedUpload`, `AddUploadTime`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Slots that sent something before they ended.
    pub successful: u64,
    /// Slots that ended having sent nothing.
    pub failed: u64,
    /// The successful slots' time, in whole seconds each.
    pub upload_secs: u64,
}

/// At most this many from one address wait at once (`IsWithinUploadScopeLimit`).
const MAX_WAITING_PER_ADDRESS: usize = 3;
/// Slots one address takes while others can use them (`MaxUploadSlotsPerScope`).
const MAX_SLOTS_PER_ADDRESS: usize = 2;
/// Slots one address takes when nobody else can use them
/// (`HardMaxUploadSlotsPerScope`, aMule-org #2043, #2092).
const HARD_MAX_SLOTS_PER_ADDRESS: usize = 10;
/// One new slot a second at most.
const START_INTERVAL: Duration = Duration::from_secs(1);
/// `SLOT_SCALING_MIN_UPLOAD`: the least limit, KiB/s, at which the slots
/// follow it, and extra slots may open.
const SLOT_SCALING_MIN_UPLOAD: u32 = 10;
/// `kUnderfillSlotMs`: the upload below the limit this long first.
const UNDERFILL_FOR: Duration = Duration::from_secs(5);
/// `kUnderfillPacingMs`: an extra slot at most this often.
const UNDERFILL_PACING: Duration = Duration::from_secs(2);
/// `kUnderfillSlotPercent`: below this share of the limit, underfilled.
const UNDERFILL_PERCENT: u64 = 95;
/// The seconds the underfill rate is averaged over
/// (`s_underfillUploadRate`, a 5-second `CPreciseRateCounter`,
/// aMule-org #2914).
const UNDERFILL_WINDOW: usize = 5;

/// The queue.
#[derive(Debug, Default)]
pub struct UploadQueue {
    config: UploadConfig,
    /// When each LowID we asked to connect was asked: each in flight for
    /// [`CONNECT_ASK_FLIGHT`], at most [`CONNECT_ASKS_IN_FLIGHT`] at once.
    connect_asks: Vec<Instant>,
    waiting: Vec<Waiting>,
    slots: Vec<Slot>,
    last_start: Option<Instant>,
    /// All slots are taken and someone waits (`m_allowKicking`).
    allow_kicking: bool,
    /// Who is connected now.
    connected: HashMap<Md4Hash, bool>,
    /// How the slots ended so far.
    sessions: SessionStats,
    /// What each peer was sent this run, every slot (`m_nTransferredUp`).
    transferred_up: HashMap<Md4Hash, u64>,
    /// The bytes sent in the second under way, since its start.
    second: Option<(Instant, u64)>,
    /// The bytes sent in each of the last whole seconds, oldest first, at
    /// most [`UNDERFILL_WINDOW`] of them (`s_underfillUploadRate`).
    last_seconds: std::collections::VecDeque<u64>,
    /// Since when the upload is below the limit (`m_underfillSince`).
    underfill_since: Option<Instant>,
    /// The extra slots granted, kept while peers come and go so those that
    /// leave are replaced (`m_extraSlots`, aMule-org #2924).
    extra_target: usize,
    /// When a slot was last ended for its time or data (`m_lastKickTick`).
    last_kick: Option<Instant>,
}

/// `UpdateAutoUpPriority`: a file on automatic priority is high with at
/// most one client for it, normal up to 20, low beyond.
pub fn auto_up_priority(queued: usize) -> u32 {
    if queued > 20 {
        priority::LOW
    } else if queued > 1 {
        priority::NORMAL
    } else {
        priority::HIGH
    }
}

/// The file priority factor of the score.
fn priority_factor(p: u32) -> f32 {
    match p {
        priority::POWERSHARE => 250.0,
        priority::VERY_HIGH => 1.8,
        priority::HIGH => 0.9,
        priority::LOW => 0.6,
        priority::VERY_LOW => 0.2,
        _ => 0.7,
    }
}

impl UploadQueue {
    pub fn new(config: UploadConfig) -> Self {
        UploadQueue {
            config,
            ..Default::default()
        }
    }

    /// A new upload limit (`MaxUpload`, KiB/s, 0 for none): the slots
    /// follow it.
    pub fn set_max_upload(&mut self, kbps: u32) {
        self.config.max_upload_kbps = kbps;
    }

    /// The settings changed while running: the slots and the waiting
    /// list follow them from now on.
    pub fn set_tuning(&mut self, t: &crate::downloader::Tuning) {
        self.config.slot_allocation_kbps = t.slot_allocation_kbps.max(1);
        self.config.queue_size = t.queue_size;
        self.config.extra_slots = t.extra_upload_slots;
    }

    pub fn config(&self) -> &UploadConfig {
        &self.config
    }

    /// `GetMaxSlots`. `rate` is the upload rate now, in bytes/s. Without a
    /// limit: one slot per `SlotAllocation` of the rate, plus two, at least
    /// 20; with one: the limit over `SlotAllocation`, at least 2. At most 250.
    pub fn max_slots(&self, rate: u64) -> usize {
        let alloc = self.config.slot_allocation_kbps.max(1) as f32;
        let n = if self.config.max_upload_kbps == 0 {
            let by_speed = (rate as f32 / 1024.0 / alloc) as u32 + 2;
            by_speed.max(20)
        } else if self.config.max_upload_kbps >= 10 {
            ((self.config.max_upload_kbps as f32 / alloc + 0.5).floor() as u32)
                .max(MIN_UP_CLIENTS_ALLOWED)
        } else {
            MIN_UP_CLIENTS_ALLOWED
        };
        n.min(MAX_UP_CLIENTS_ALLOWED) as usize
    }

    /// The second under way rolled over once it is done: its bytes kept,
    /// and a second each for those that passed with nothing sent.
    fn roll_second(&mut self, now: Instant) {
        let Some((start, bytes)) = self.second else {
            self.second = Some((now, 0));
            return;
        };
        let elapsed = now.saturating_duration_since(start).as_secs();
        if elapsed == 0 {
            return;
        }
        self.last_seconds.push_back(bytes);
        for _ in 1..elapsed.min(UNDERFILL_WINDOW as u64) {
            self.last_seconds.push_back(0);
        }
        while self.last_seconds.len() > UNDERFILL_WINDOW {
            self.last_seconds.pop_front();
        }
        self.second = Some((now, 0));
    }

    /// `GetUnderfillUploadRate`: the bytes a second over the last five
    /// whole seconds (fewer at the start), which a single burst cannot
    /// lift above the limit's 95% as the last second alone could.
    fn underfill_rate(&self) -> u64 {
        match self.last_seconds.len() {
            0 => 0,
            n => self.last_seconds.iter().sum::<u64>() / n as u64,
        }
    }

    /// `IsUploadRateUnderfilled`: a limit of at least
    /// [`SLOT_SCALING_MIN_UPLOAD`] (none never is), and the upload of the
    /// last five seconds below 95% of it.
    fn underfilled(&self) -> bool {
        let cap = self.config.max_upload_kbps;
        if cap < SLOT_SCALING_MIN_UPLOAD {
            return false;
        }
        self.underfill_rate() * 100 < u64::from(cap) * 1024 * UNDERFILL_PERCENT
    }

    /// `UnderfillHasRoom`: extra slots on, underfilled, and fewer slots
    /// than the base count and half again (at least one more, at most
    /// 250). aMule also wants under 90% of the slots' sockets with full
    /// send buffers; remule does not see its sockets' buffers here.
    fn underfill_has_room(&self, rate: u64) -> bool {
        if !self.config.extra_slots || !self.underfilled() {
            return false;
        }
        self.slots.len() < self.extra_slot_cap(rate)
    }

    /// `GetExtraSlotCap`: the base slots and half again (at least one
    /// more), at most 250.
    fn extra_slot_cap(&self, rate: u64) -> usize {
        let base = self.max_slots(rate);
        (base + (base / 2).max(1)).min(MAX_UP_CLIENTS_ALLOWED as usize)
    }

    /// `GetUploadSlotCeiling`: the slots that may be held now. The base
    /// count ([`UploadQueue::max_slots`]); with `ExtraUploadSlots`, while
    /// the upload is below the limit, the base and the extra slots granted
    /// (or the slots held, if more), and one more once it has been for 5
    /// seconds and the last slot opened 2 seconds ago; never past the cap.
    pub fn slot_ceiling(&self, rate: u64, now: Instant) -> usize {
        let base = self.max_slots(rate);
        if !self.config.extra_slots || !self.underfilled() {
            return base;
        }
        let cap = self.extra_slot_cap(rate);
        let ceiling = (base + self.extra_target).max(self.slots.len()).min(cap);
        let paced = self
            .last_start
            .is_none_or(|t| now.saturating_duration_since(t) >= UNDERFILL_PACING);
        let long_enough = self
            .underfill_since
            .is_some_and(|t| now.saturating_duration_since(t) >= UNDERFILL_FOR);
        if paced && long_enough && self.underfill_has_room(rate) && ceiling < cap {
            ceiling + 1
        } else {
            ceiling
        }
    }

    /// [`UploadQueue::queued_for`] for every file that has clients.
    pub fn queued_counts(&self) -> HashMap<Md4Hash, usize> {
        let mut n: HashMap<Md4Hash, usize> = HashMap::new();
        for f in self
            .waiting
            .iter()
            .map(|w| w.file)
            .chain(self.slots.iter().map(|s| s.file))
        {
            *n.entry(f).or_default() += 1;
        }
        n
    }

    /// The clients a file is the upload file of, waiting or with a slot
    /// (`GetQueuedCount`).
    pub fn queued_for(&self, file: &Md4Hash) -> usize {
        self.waiting.iter().filter(|w| &w.file == file).count()
            + self.slots.iter().filter(|s| &s.file == file).count()
    }

    /// `CalculateScoreInternal` for a waiting peer, its file's priority
    /// being `auto_prio` when automatic.
    fn score(w: &Waiting, now: Instant, auto_prio: u32) -> u32 {
        // The friend slot (`IsFriend() && GetFriendSlot() && !HasLowID()`).
        if w.asker.friend_slot && !w.asker.low_id {
            return 0x0FFF_FFFF;
        }
        let mut s = now.saturating_duration_since(w.wait_start).as_secs_f32();
        s *= w.asker.score_ratio;
        s *= priority_factor(if w.auto_priority {
            auto_prio
        } else {
            w.priority
        });
        if w.asker.old_emule {
            s *= 0.5;
        }
        s as u32
    }

    /// The waiting peers, best first.
    fn sort(&mut self, now: Instant) {
        // Each file's automatic priority, by its clients now.
        let auto: HashMap<Md4Hash, u32> = self
            .queued_counts()
            .into_iter()
            .map(|(f, n)| (f, auto_up_priority(n)))
            .collect();
        // Stable: equal scores keep their order of arrival.
        self.waiting
            .sort_by_key(|w| std::cmp::Reverse(Self::score(w, now, auto[&w.file])));
    }

    fn rank_of(&self, hash: &Md4Hash) -> Option<u16> {
        self.waiting
            .iter()
            .position(|w| &w.asker.user_hash == hash)
            .map(|i| (i + 1).min(u16::MAX as usize) as u16)
    }

    /// Its place in the queue, 1 first.
    pub fn rank(&mut self, hash: &Md4Hash, now: Instant) -> Option<u16> {
        self.sort(now);
        self.rank_of(hash)
    }

    pub fn waiting_count(&self) -> usize {
        self.waiting.len()
    }

    /// The waiting peers, in the order of their last sort (best first),
    /// each with its score at `now`.
    pub fn waiting(&self, now: Instant) -> Vec<WaitingView> {
        let counts = self.queued_counts();
        self.waiting
            .iter()
            .enumerate()
            .map(|(i, w)| WaitingView {
                user_hash: w.asker.user_hash,
                ip: w.asker.ip,
                file: w.file,
                wait_start: w.wait_start,
                hello: w.asker.hello.clone(),
                rank: (i + 1).min(u16::MAX as usize) as u16,
                score: Self::score(w, now, auto_up_priority(counts[&w.file])),
            })
            .collect()
    }

    /// A waiting peer's address, whether it takes obfuscated UDP, and its
    /// last hello.
    pub fn asker_of(&self, hash: &Md4Hash) -> Option<(IpAddr, bool, ed2k_peer::Hello)> {
        let a = &self
            .waiting
            .iter()
            .find(|w| &w.asker.user_hash == hash)?
            .asker;
        Some((a.ip, a.crypt_udp, a.hello.clone()?))
    }

    /// The last hello of a peer waiting or with a slot.
    pub fn hello_of(&self, hash: &Md4Hash) -> Option<&ed2k_peer::Hello> {
        self.slots
            .iter()
            .map(|s| &s.asker)
            .chain(self.waiting.iter().map(|w| &w.asker))
            .find(|a| &a.user_hash == hash)
            .and_then(|a| a.hello.as_ref())
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn has_slot(&self, hash: &Md4Hash) -> bool {
        self.slots.iter().any(|s| &s.asker.user_hash == hash)
    }

    /// The slots (`GetUploadingList`): who, which file, since when and how
    /// much this session.
    pub fn slots(&self) -> Vec<SlotView> {
        self.slots
            .iter()
            .map(|s| SlotView {
                user_hash: s.asker.user_hash,
                ip: s.asker.ip,
                file: s.file,
                started: s.started,
                sent: s.sent,
            })
            .collect()
    }

    /// The file a peer with a slot is downloading.
    /// How the slots ended so far.
    pub fn session_stats(&self) -> SessionStats {
        self.sessions
    }

    /// `CUploadQueue::RemoveFromUploadQueue`'s statistics for a slot that
    /// ended: successful, with its time, when the peer was ever sent
    /// something this run (`GetTransferredUp`, every slot it had), else
    /// failed.
    fn count_ended(&mut self, s: &Slot, now: Instant) {
        if self.transferred_up(&s.asker.user_hash) > 0 {
            self.sessions.successful += 1;
            self.sessions.upload_secs += now.saturating_duration_since(s.started).as_secs();
        } else {
            self.sessions.failed += 1;
        }
    }

    /// What `user` was sent this run, every slot (`GetTransferredUp`).
    pub fn transferred_up(&self, user: &Md4Hash) -> u64 {
        self.transferred_up.get(user).copied().unwrap_or(0)
    }

    pub fn slot_file(&self, hash: &Md4Hash) -> Option<Md4Hash> {
        self.slots
            .iter()
            .find(|s| &s.asker.user_hash == hash)
            .map(|s| s.file)
    }

    /// Slots held from `ip`'s scope: the address, or its IPv6 /64
    /// (`UploadSlotsInScope`, aMule-org #2043).
    fn slots_at(&self, ip: &IpAddr) -> usize {
        let scope = rate_limit_scope(*ip);
        self.slots
            .iter()
            .filter(|s| rate_limit_scope(s.asker.ip) == scope)
            .count()
    }

    fn take_slot(&mut self, i: usize, now: Instant) -> Md4Hash {
        let w = self.waiting.remove(i);
        let hash = w.asker.user_hash;
        self.slots.push(Slot {
            asker: w.asker,
            file: w.file,
            priority: w.priority,
            started: now,
            sent: 0,
        });
        self.last_start = Some(now);
        // An extra slot opened: the target never lowers here, so it holds
        // when several peers leave at once. The base does not follow the
        // rate where extra slots apply (a limit is set).
        let base = self.max_slots(0);
        if self.config.extra_slots && self.slots.len() > base {
            self.extra_target = self.extra_target.max(self.slots.len() - base);
        }
        hash
    }

    /// `AddClientToQueue`: a peer asked for `file` (`OP_STARTUPLOADREQ`).
    /// `priority` is the file's upload priority (`known_met::priority`), or
    /// `auto` for an automatic one. `rate` is the upload rate now.
    pub fn request(
        &mut self,
        asker: Asker,
        file: Md4Hash,
        file_priority: u32,
        auto: bool,
        rate: u64,
        now: Instant,
    ) -> Answer {
        let hash = asker.user_hash;
        self.connected.insert(hash, true);
        // Already uploading: it probably wants another file.
        if let Some(s) = self.slots.iter_mut().find(|s| s.asker.user_hash == hash) {
            s.file = file;
            return Answer::Slot;
        }
        let max = self.slot_ceiling(rate, now);
        if let Some(i) = self.waiting.iter().position(|w| w.asker.user_hash == hash) {
            let w = &mut self.waiting[i];
            w.last_request = now;
            w.asked_to_connect = false;
            w.connected = true;
            w.file = file;
            w.priority = file_priority;
            w.auto_priority = auto;
            w.asker = asker;
            // A LowID whose turn came while it was away: the extra slot
            // (`TryTakeLowIdAlternationSlot`).
            if w.add_next_connect && self.slots.len() <= max {
                self.take_slot(i, now);
                return Answer::Slot;
            }
            self.sort(now);
            return Answer::Queued(self.rank_of(&hash).unwrap_or(1));
        }
        // `IsWithinUploadScopeLimit`: an IPv6 /64 is one address.
        let scope = rate_limit_scope(asker.ip);
        let same_address = self
            .waiting
            .iter()
            .filter(|w| rate_limit_scope(w.asker.ip) == scope)
            .count();
        if same_address >= MAX_WAITING_PER_ADDRESS || self.waiting.len() >= self.config.queue_size {
            return Answer::Refused;
        }
        let ip = asker.ip;
        self.waiting.push(Waiting {
            asker,
            file,
            priority: file_priority,
            auto_priority: auto,
            wait_start: now,
            last_request: now,
            connected: true,
            add_next_connect: false,
            asked_to_connect: false,
        });
        // Nobody else waits and a slot is free: straight in.
        let started_recently = self
            .last_start
            .is_some_and(|t| now.saturating_duration_since(t) < START_INTERVAL);
        if self.waiting.len() == 1
            && !started_recently
            && self.slots.len() < max
            && self.slots_at(&ip) < HARD_MAX_SLOTS_PER_ADDRESS
        {
            self.take_slot(0, now);
            return Answer::Slot;
        }
        self.sort(now);
        Answer::Queued(self.rank_of(&hash).unwrap_or(1))
    }

    /// `GetWaitingClientByIP_UDP` (ignoring the port when only one peer
    /// waits from `ip`) and the `OP_REASKFILEPING` half of
    /// `CClientUDPSocket::ProcessPacket`, for a shared `file`.
    pub fn udp_reask(&mut self, ip: IpAddr, port: u16, file: Md4Hash, now: Instant) -> UdpReask {
        let by_port = self
            .waiting
            .iter()
            .position(|w| w.asker.ip == ip && w.asker.udp_port == port);
        let i = match by_port {
            Some(i) => i,
            None => {
                let same_ip: Vec<usize> = (0..self.waiting.len())
                    .filter(|&i| self.waiting[i].asker.ip == ip)
                    .collect();
                // `MatchUdpSource` (aMule-org #2827, #3026): else the
                // IPv6 a waiting peer advertised in its own hello, at its
                // UDP port, when only one did.
                let alias: Vec<usize> = (0..self.waiting.len())
                    .filter(|&i| {
                        let a = &self.waiting[i].asker;
                        a.udp_port == port
                            && a.hello
                                .as_ref()
                                .and_then(|h| h.ipv6)
                                .is_some_and(|v6| IpAddr::V6(v6) == ip)
                    })
                    .collect();
                match (&same_ip[..], &alias[..]) {
                    ([i], _) => *i,
                    ([], [i]) => *i,
                    ([], []) => {
                        return UdpReask::Unknown {
                            queue_full: self.waiting.len() + 50 > self.config.queue_size,
                        }
                    }
                    _ => return UdpReask::Ambiguous,
                }
            }
        };
        // At its alias the port it asks from is the one we know already.
        let by_alias = self.waiting[i].asker.ip != ip;
        let w = &mut self.waiting[i];
        if w.file != file {
            return UdpReask::OtherFile {
                user: w.asker.user_hash,
                crypt_udp: w.asker.crypt_udp,
            };
        }
        // `SetUDPPort`, `SetLastUpRequest`.
        if !by_alias {
            w.asker.udp_port = port;
        }
        w.last_request = now;
        w.asked_to_connect = false;
        let (user, udp_version, crypt_udp) =
            (w.asker.user_hash, w.asker.udp_version, w.asker.crypt_udp);
        self.sort(now);
        UdpReask::Waiting {
            user,
            rank: self.rank_of(&user).unwrap_or(1),
            udp_version,
            crypt_udp,
        }
    }

    /// `CUploadQueue::Process` / `SortGetBestClient`: drop peers that
    /// stopped asking, and fill a free slot with the best peer that can
    /// take it. `rate` is the upload rate now.
    pub fn process(&mut self, rate: u64, now: Instant) -> Vec<QueueAction> {
        self.process_skipping(rate, now, &|_| false)
    }

    /// [`UploadQueue::process`], passing over the peers at the addresses
    /// `banned` names: a banned peer keeps its place but gets no slot, as
    /// `SortGetBestClient` skips one (aMule-org #2554; eMule gives it a
    /// score of 0).
    pub fn process_skipping(
        &mut self,
        rate: u64,
        now: Instant,
        banned: &dyn Fn(&IpAddr) -> bool,
    ) -> Vec<QueueAction> {
        let purge = self.config.purge_after;
        self.waiting
            .retain(|w| now.saturating_duration_since(w.last_request) <= purge);
        let mut out = Vec::new();
        // `UpdateUnderfillState`: counted only while every base slot is
        // held (aMule-org #2914), so free base slots are filled first. The
        // extra slots granted are forgotten below the base, and cut to
        // those held once the line is full.
        self.roll_second(now);
        let base = self.max_slots(rate);
        if self.slots.len() < base || !self.config.extra_slots {
            self.extra_target = 0;
        } else if !self.underfilled() {
            self.extra_target = self.extra_target.min(self.slots.len() - base);
        }
        if !self.underfilled() || self.slots.len() < base {
            self.underfill_since = None;
        } else if self.underfill_since.is_none() {
            self.underfill_since = Some(now);
        }
        let started_recently = self
            .last_start
            .is_some_and(|t| now.saturating_duration_since(t) < START_INTERVAL);
        if self.waiting.is_empty() || started_recently {
            self.allow_kicking = false;
            return out;
        }
        if self.slots.len() >= self.slot_ceiling(rate, now) {
            // A slot may still open: nobody is kicked meanwhile. With the
            // line full, the extra slots close one per 5 seconds, so the
            // rate can settle (aMule-org #2924); past the cap, as fast as
            // ever.
            let draining = self.config.extra_slots
                && !self.underfilled()
                && self.slots.len() > base
                && self.slots.len() <= self.extra_slot_cap(rate)
                && self
                    .last_kick
                    .is_some_and(|t| now.saturating_duration_since(t) < UNDERFILL_FOR);
            self.allow_kicking = !self.underfill_has_room(rate) && !draining;
            return out;
        }
        self.allow_kicking = false;
        self.sort(now);
        let mut pick = None;
        // The first one its address's cap holds back that could take a
        // spare slot now: it gets the slot when nobody else can.
        let mut over_cap = None;
        for i in 0..self.waiting.len() {
            let w = &self.waiting[i];
            if banned(&w.asker.ip) {
                continue;
            }
            let waits_for_connect = w.asker.low_id && !w.connected;
            // A friend slot is the user's own grant: no cap per address.
            let held = if w.asker.friend_slot {
                0
            } else {
                self.slots_at(&w.asker.ip)
            };
            if held >= MAX_SLOTS_PER_ADDRESS {
                if !waits_for_connect && over_cap.is_none() && held < HARD_MAX_SLOTS_PER_ADDRESS {
                    over_cap = Some(i);
                }
                continue;
            }
            if waits_for_connect {
                // Its turn: it gets the slot when it next connects, and is
                // asked to connect now, once between two of its requests.
                self.connect_asks
                    .retain(|t| now.saturating_duration_since(*t) < CONNECT_ASK_FLIGHT);
                let w = &mut self.waiting[i];
                w.add_next_connect = true;
                if !w.asked_to_connect && self.connect_asks.len() < CONNECT_ASKS_IN_FLIGHT {
                    w.asked_to_connect = true;
                    self.connect_asks.push(now);
                    out.push(QueueAction::AskToConnect(w.asker.user_hash));
                }
                continue;
            }
            pick = Some(i);
            break;
        }
        // A soft cap: with nobody else able to take the free slot, a
        // capped address gets it, up to the hard cap. Once others wait,
        // kicking resumes and rotation brings it back under.
        if let Some(i) = pick.or(over_cap) {
            let connected = self.waiting[i].connected;
            let hash = self.take_slot(i, now);
            out.push(if connected {
                QueueAction::GiveSlot(hash)
            } else {
                QueueAction::CallBack(hash)
            });
        }
        out
    }

    /// `CheckForTimeOver` after sending `bytes` to a peer with a slot: when
    /// others wait and the slot has had an hour or 10 MB, it goes back to
    /// waiting (one per round).
    pub fn sent(&mut self, hash: &Md4Hash, bytes: u64, now: Instant) -> Option<QueueAction> {
        let i = self.slots.iter().position(|s| &s.asker.user_hash == hash)?;
        self.roll_second(now);
        if let Some((_, b)) = &mut self.second {
            *b += bytes;
        }
        let s = &mut self.slots[i];
        s.sent += bytes;
        *self.transferred_up.entry(*hash).or_default() += bytes;
        // Never the friend.
        if !self.allow_kicking || s.priority == priority::POWERSHARE || s.asker.friend_slot {
            return None;
        }
        let over = now.saturating_duration_since(s.started) > self.config.slot_time
            || s.sent > self.config.slot_bytes;
        if !over {
            return None;
        }
        self.allow_kicking = false;
        self.last_kick = Some(now);
        // An extra slot closing with the line full: one fewer to keep.
        if self.config.extra_slots && self.slots.len() > self.max_slots(0) && !self.underfilled() {
            self.extra_target = self.extra_target.saturating_sub(1);
        }
        let s = self.slots.remove(i);
        self.count_ended(&s, now);
        let connected = self.connected.get(hash).copied().unwrap_or(false);
        self.waiting.push(Waiting {
            asker: s.asker,
            file: s.file,
            priority: s.priority,
            auto_priority: false,
            wait_start: now,
            last_request: now,
            connected,
            add_next_connect: false,
            asked_to_connect: false,
        });
        Some(QueueAction::TakeSlot(*hash))
    }

    /// `SuspendUpload(hash, false)`: the slot of `user` is ended and the
    /// peer put back in the queue, to be given one again once the file can
    /// be read (a download completing, between its `.part` and the shared
    /// file). False when it had no slot.
    pub fn suspend(&mut self, user: &Md4Hash, now: Instant) -> bool {
        let Some(i) = self.slots.iter().position(|s| &s.asker.user_hash == user) else {
            return false;
        };
        let s = self.slots.remove(i);
        self.count_ended(&s, now);
        let connected = self.connected.get(user).copied().unwrap_or(false);
        self.waiting.push(Waiting {
            asker: s.asker,
            file: s.file,
            priority: s.priority,
            auto_priority: false,
            wait_start: now,
            last_request: now,
            connected,
            add_next_connect: false,
            asked_to_connect: false,
        });
        true
    }

    /// The slot ended (`RemoveFromUploadQueue`): the peer cancelled or
    /// finished, or its connection went. It is not put back in the queue.
    pub fn ended(&mut self, hash: &Md4Hash) -> bool {
        self.ended_at(hash, Instant::now())
    }

    /// [`UploadQueue::ended`], at `now`.
    pub fn ended_at(&mut self, hash: &Md4Hash, now: Instant) -> bool {
        let mut found = false;
        while let Some(i) = self.slots.iter().position(|s| &s.asker.user_hash == hash) {
            let s = self.slots.remove(i);
            self.count_ended(&s, now);
            found = true;
        }
        found
    }

    /// Whether the peer is connected now. A waiting peer keeps its place
    /// either way; a slot ends with its connection.
    /// Whether the peer under `hash` has a friend slot, now that its
    /// signature said whether it is the friend (aMule-org #3020).
    pub fn set_friend_slot(&mut self, hash: &Md4Hash, slot: bool) {
        for w in self
            .waiting
            .iter_mut()
            .filter(|w| &w.asker.user_hash == hash)
        {
            w.asker.friend_slot = slot;
        }
        for s in self.slots.iter_mut().filter(|s| &s.asker.user_hash == hash) {
            s.asker.friend_slot = slot;
        }
    }

    pub fn set_connected(&mut self, hash: &Md4Hash, connected: bool) {
        self.connected.insert(*hash, connected);
        for w in self
            .waiting
            .iter_mut()
            .filter(|w| &w.asker.user_hash == hash)
        {
            w.connected = connected;
        }
        if !connected {
            self.ended(hash);
        }
    }

    /// The peers at `ip` with a slot or a place in the queue.
    pub fn users_at(&self, ip: &IpAddr) -> Vec<Md4Hash> {
        let mut users: Vec<Md4Hash> = self
            .slots
            .iter()
            .map(|s| &s.asker)
            .chain(self.waiting.iter().map(|w| &w.asker))
            .filter(|a| &a.ip == ip)
            .map(|a| a.user_hash)
            .collect();
        users.sort_unstable_by_key(|h| h.0);
        users.dedup();
        users
    }

    /// Leave the queue entirely (banned, or the file is no longer shared).
    pub fn remove(&mut self, hash: &Md4Hash) {
        self.ended(hash);
        self.waiting.retain(|w| &w.asker.user_hash != hash);
    }
}
