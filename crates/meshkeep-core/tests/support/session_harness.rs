pub const SESSION_SEED: u64 = 0x5030_5eed_0000_0003;
pub const SESSION_DEPOTS: [DepotId; 4] = [
    DepotId([0xd1, 0x00, 0x00, 0x03]),
    DepotId([0xd2, 0x00, 0x00, 0x03]),
    DepotId([0xd3, 0x00, 0x00, 0x03]),
    DepotId([0xd4, 0x00, 0x00, 0x03]),
];
pub const SESSION_EPOCHS: [StoreEpoch; 4] = [
    StoreEpoch(0x1103),
    StoreEpoch(0x1203),
    StoreEpoch(0x1303),
    StoreEpoch(0x1403),
];

pub fn depot_announce_with_via(
    id: DepotId,
    epoch: StoreEpoch,
    counter: u32,
    newest: u32,
    prefixes: &[Prefix],
    via: &Path,
    remaining: &Path,
) -> RawPacket {
    let mut pv: heapless::Vec<Prefix, 16> = heapless::Vec::new();
    for p in prefixes.iter().take(16) {
        let _ = pv.push(*p);
    }
    let ann = Announce {
        depot_time: 5000,
        oldest_age: 0,
        held: newest.min(u16::MAX as u32) as u16,
        newest_index: newest,
        fingerprint: 0,
        via: via.clone(),
        prefixes: pv,
    };
    let hdr = LinkHeader {
        kind: LinkKind::Announce,
        depot: id,
        epoch,
        n: counter.to_le_bytes(),
    };
    let payload = link::seal(
        &keys().link(id),
        &hdr,
        0,
        &ann.encode_body(),
        true,
        remaining.bytes().len(),
    )
    .unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: remaining.clone(),
        payload,
    }
}

pub fn depot_list_reply(
    id: DepotId,
    epoch: StoreEpoch,
    tag: [u8; 4],
    store: &[Prefix],
    since: u32,
    max: u8,
) -> RawPacket {
    let mut prefixes: heapless::Vec<Prefix, 32> = heapless::Vec::new();
    let mut through = since;
    for (i, p) in store.iter().enumerate() {
        let index = i as u32 + 1;
        if index > since && prefixes.len() < usize::from(max) {
            if prefixes.push(*p).is_err() {
                break;
            }
            through = index;
        }
    }
    let list = List {
        more: through < store.len() as u32,
        through,
        prefixes,
    };
    let hdr = LinkHeader {
        kind: LinkKind::List,
        depot: id,
        epoch,
        n: tag,
    };
    let payload = link::seal(&keys().link(id), &hdr, 0, &list.encode_body(), true, 0).unwrap();
    RawPacket {
        route: Route::Direct,
        payload_type: PT_RAW_CUSTOM,
        path: empty_path(),
        payload,
    }
}

pub fn session_message(i: u32) -> (RawPacket, Prefix) {
    let stream = i / 100;
    let seq = i % 100;
    let hdr = RecordHeader {
        version: 1,
        kind: 1,
        attempt: 0,
        sender_prefix: [0x40 + stream as u8, 0x11, 0x22, 0x33],
        sender_epoch: 0x2200 + stream as u16,
        sequence: seq,
        timestamp: WALL0 + i,
    };
    let text = alloc::format!("msg {i}");
    let content = Content::Text(heapless::String::try_from(text.as_str()).unwrap());
    let rec = record::build(&keys(), &hdr, &content).unwrap();
    let payload = channel::seal(&keys(), &rec).unwrap();
    let prefix = content_hash(&payload).prefix();
    let raw = RawPacket {
        route: Route::Flood,
        payload_type: PT_GRP_DATA,
        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
        payload: payload.clone(),
    };
    (raw, prefix)
}

pub fn decode_session_request(raw: &RawPacket) -> Option<(DepotId, LinkHeader, Request)> {
    if raw.payload_type != PT_RAW_CUSTOM {
        return None;
    }
    for id in SESSION_DEPOTS {
        if let Ok((hdr, req)) = Request::open(&keys().link(id), &raw.payload) {
            return Some((id, hdr, req));
        }
    }
    None
}

pub struct SessionDepot {
    id: DepotId,
    epoch: StoreEpoch,
    counter: u32,
    store: Vec<Prefix>,
    newest: u32,
}

impl SessionDepot {
    fn new(i: usize, store: Vec<Prefix>, newest: u32) -> Self {
        Self {
            id: SESSION_DEPOTS[i],
            epoch: SESSION_EPOCHS[i],
            counter: 0,
            store,
            newest,
        }
    }

    fn announce(&mut self, prefixes: &[Prefix]) -> RawPacket {
        self.counter += 1;
        depot_announce_with_via(
            self.id,
            self.epoch,
            self.counter,
            self.newest,
            prefixes,
            &empty_path(),
            &empty_path(),
        )
    }

    fn list_reply(&self, tag: [u8; 4], since: u32, max: u8) -> RawPacket {
        depot_list_reply(self.id, self.epoch, tag, &self.store, since, max)
    }
}

pub struct Session {
    pub m: Member,
    rng: Xorshift,
    mono: Millis,
    message_texts: Vec<String>,
    saw_discarded: bool,
    sent: Vec<RawPacket>,
}

impl Session {
    pub fn new(limits: MemberLimits, seed: u64) -> Self {
        let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&SESSION_DEPOTS));
        cfg.limits = limits;
        cfg.outbox_timers.check0 = 24 * 3_600_000;
        let mut s = Self {
            m: Member::new(cfg),
            rng: Xorshift(seed),
            mono: 1000,
            message_texts: Vec::new(),
            saw_discarded: false,
            sent: Vec::new(),
        };
        let now = s.now();
        s.m.start(now, &mut s.rng).unwrap();
        s.drain(true);
        s
    }

    fn now(&self) -> Now {
        Now::new(self.mono, Some(WALL0 + (self.mono / 1000) as u32))
    }

    fn feed(&mut self, raw: &RawPacket) {
        let now = self.now();
        let bytes = raw.encode().unwrap();
        assert!(self.m.on_rx(now, &bytes, &mut self.rng));
    }

    fn drain(&mut self, report: bool) {
        for _ in 0..10_000 {
            let mut any = false;
            while let Some(o) = self.m.poll_output() {
                any = true;
                match o {
                    MemberOutput::Event(MemberEvent::Message { text, .. }) => {
                        self.message_texts.push(text);
                    }
                    MemberOutput::Event(MemberEvent::State {
                        state: OutboxState::Discarded,
                        ..
                    }) => self.saw_discarded = true,
                    MemberOutput::Event(_) => {}
                    MemberOutput::Persist { .. } => {
                        let now = self.now();
                        self.m.persist_done(now, true);
                    }
                }
            }
            let now = self.now();
            if let Some(t) = self.m.poll_transmit(now) {
                any = true;
                let raw = RawPacket::decode(&t.raw).unwrap();
                if raw.payload_type == PT_RAW_CUSTOM {
                    self.sent.push(raw);
                }
                if report && let Some(h) = t.handle {
                    self.m.transmitted(now, h, &mut self.rng);
                }
            }
            if !any {
                break;
            }
        }
    }

    fn process_requests(
        &mut self,
        seen: &mut usize,
        depots: &mut [SessionDepot; 4],
        gets: &mut Vec<Prefix>,
        answer_lists: bool,
    ) {
        while *seen < self.sent.len() {
            let raw = self.sent[*seen].clone();
            *seen += 1;
            let Some((id, hdr, req)) = decode_session_request(&raw) else {
                continue;
            };
            if let Op::Get { prefixes } = &req.op {
                gets.extend(prefixes.iter().copied());
            }
            if answer_lists && let Op::List { since, max } = req.op {
                let reply = depots
                    .iter()
                    .find(|d| d.id == id)
                    .map(|d| d.list_reply(hdr.n, since, max));
                if let Some(reply) = reply {
                    self.feed(&reply);
                    self.drain(true);
                }
            }
        }
    }

    pub fn run(&mut self) -> SessionOutcome {
        let mut message_prefixes = Vec::with_capacity(500);
        let mut own_ids = Vec::new();
        let mut own_count = 0u32;
        for i in 0..500u32 {
            let (raw, prefix) = session_message(i);
            message_prefixes.push(prefix);
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
            self.drain(true);
            self.feed(&raw);
            self.drain(true);
            if i % 50 == 49 {
                let (duplicate, _) = session_message(i - 20);
                self.feed(&duplicate);
                self.drain(true);
            }
            if i % 16 == 15 && own_count < 30 {
                let text = alloc::format!("own {own_count}");
                let now = self.now();
                let id = self.m.send(now, &text, &mut self.rng).unwrap().unwrap();
                own_ids.push(id);
                own_count += 1;
                self.drain(true);
            }
        }
        let now = self.now();
        self.m.discard(now, own_ids[0], &mut self.rng).unwrap();
        self.drain(true);

        let mut depots = [
            SessionDepot::new(0, message_prefixes.clone(), 500),
            SessionDepot::new(1, Vec::new(), 0),
            SessionDepot::new(2, Vec::new(), 0),
            SessionDepot::new(3, Vec::new(), 0),
        ];
        let mut seen = 0usize;
        let mut gets = Vec::new();
        self.process_requests(&mut seen, &mut depots, &mut gets, false);

        let ann = depots[0].announce(&[]);
        self.feed(&ann);
        for _ in 0..200 {
            self.drain(true);
            self.process_requests(&mut seen, &mut depots, &mut gets, true);
            if self.m.sync_state(SESSION_DEPOTS[0]) == Some(SyncState::Idle) {
                break;
            }
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
        }
        assert_eq!(self.m.sync_state(SESSION_DEPOTS[0]), Some(SyncState::Idle));

        for k in 1..4 {
            let ann = depots[k].announce(&[]);
            self.feed(&ann);
            for _ in 0..200 {
                self.drain(true);
                self.process_requests(&mut seen, &mut depots, &mut gets, true);
                if self.m.sync_state(SESSION_DEPOTS[k]) == Some(SyncState::Idle) {
                    break;
                }
                self.mono += 1000;
                let now = self.now();
                self.m.tick(now, &mut self.rng);
            }
            assert_eq!(self.m.sync_state(SESSION_DEPOTS[k]), Some(SyncState::Idle));
        }

        for (k, depot) in depots.iter_mut().enumerate() {
            for n in 0..8u8 {
                let mut pre: heapless::Vec<Prefix, 16> = heapless::Vec::new();
                for j in 0..16u8 {
                    let _ = pre.push(Prefix([0x80 | k as u8, n, j, 0x5a]));
                }
                let ann = depot.announce(&pre);
                self.feed(&ann);
            }
            self.drain(true);
        }
        self.process_requests(&mut seen, &mut depots, &mut gets, false);

        let own_states = own_ids.iter().map(|id| self.m.outbox_state(id)).collect();
        let message_texts = core::mem::take(&mut self.message_texts);
        let discarded_state = self.saw_discarded;
        SessionOutcome {
            message_texts,
            own_states,
            discarded_state,
            gets,
            view_items: self.m.view().items().len(),
            held_window: message_prefixes[436..500].to_vec(),
        }
    }
}

pub struct SessionOutcome {
    pub message_texts: Vec<String>,
    pub own_states: Vec<Option<OutboxState>>,
    pub discarded_state: bool,
    pub gets: Vec<Prefix>,
    pub view_items: usize,
    pub held_window: Vec<Prefix>,
}

/// Prebuilt worst-case inputs. Build before the heap measurement so harness
/// buffers are not counted in the member peak.
pub struct WorstInputs {
    pub regular: Vec<Vec<u8>>,
    pub prefixes: Vec<Prefix>,
    pub long_complete: Vec<Vec<Vec<u8>>>,
    pub long_partial: Vec<Vec<u8>>,
}

impl WorstInputs {
    pub fn build() -> Self {
        let mut regular = Vec::with_capacity(300);
        let mut prefixes = Vec::with_capacity(300);
        for i in 0..300u32 {
            let stream = if i < 256 { i } else { i - 256 };
            let seq = if i < 256 { 0 } else { 1 };
            let hdr = RecordHeader {
                version: 1,
                kind: 1,
                attempt: 0,
                sender_prefix: [0x20, (stream >> 8) as u8, stream as u8, 0x77],
                sender_epoch: 0x3300,
                sequence: seq,
                timestamp: WALL0 + i,
            };
            let text = alloc::format!("w {i}");
            let content = Content::Text(heapless::String::try_from(text.as_str()).unwrap());
            let rec = record::build(&keys(), &hdr, &content).unwrap();
            let payload = channel::seal(&keys(), &rec).unwrap();
            prefixes.push(content_hash(&payload).prefix());
            let raw = RawPacket {
                route: Route::Flood,
                payload_type: PT_GRP_DATA,
                path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
                payload,
            };
            regular.push(raw.encode().unwrap().iter().copied().collect());
        }
        #[allow(unused_mut)]
        let mut long_complete = Vec::new();
        #[allow(unused_mut)]
        let mut long_partial = Vec::new();
        #[cfg(feature = "raptorq")]
        {
            for m in 0..2u32 {
                let mut text = alloc::format!("long complete {m} ");
                while text.len() < 190 {
                    text.push(char::from(b'a' + (text.len() % 26) as u8));
                }
                let hdr = RecordHeader {
                    version: 1,
                    kind: 2,
                    attempt: 0,
                    sender_prefix: [0x90, m as u8, 0x11, 0x22],
                    sender_epoch: 0x4400,
                    sequence: 0,
                    timestamp: WALL0,
                };
                let recs = coded::encode_long(&keys(), &hdr, &text).unwrap();
                let mut pieces = Vec::new();
                for rec in recs {
                    let payload = channel::seal(&keys(), &rec).unwrap();
                    let raw = RawPacket {
                        route: Route::Flood,
                        payload_type: PT_GRP_DATA,
                        path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
                        payload,
                    };
                    pieces.push(raw.encode().unwrap().iter().copied().collect());
                }
                long_complete.push(pieces);
            }
            for m in 0..2u32 {
                let mut text = alloc::format!("long partial {m} ");
                while text.len() < 190 {
                    text.push(char::from(b'a' + (text.len() % 26) as u8));
                }
                let hdr = RecordHeader {
                    version: 1,
                    kind: 2,
                    attempt: 0,
                    sender_prefix: [0x91, m as u8, 0x11, 0x22],
                    sender_epoch: 0x4500,
                    sequence: 0,
                    timestamp: WALL0,
                };
                let recs = coded::encode_long(&keys(), &hdr, &text).unwrap();
                let payload = channel::seal(&keys(), &recs[0]).unwrap();
                let raw = RawPacket {
                    route: Route::Flood,
                    payload_type: PT_GRP_DATA,
                    path: Path::from_wire(0x41, &[0x12, 0x34]).unwrap(),
                    payload,
                };
                long_partial.push(raw.encode().unwrap().iter().copied().collect());
            }
        }
        Self {
            regular,
            prefixes,
            long_complete,
            long_partial,
        }
    }
}

#[derive(Clone, Copy)]
pub struct WorstDepot {
    pub id: DepotId,
    pub epoch: StoreEpoch,
    pub counter: u32,
    pub newest: u32,
}

impl WorstDepot {
    fn new(i: usize, newest: u32) -> Self {
        Self {
            id: SESSION_DEPOTS[i],
            epoch: SESSION_EPOCHS[i],
            counter: 0,
            newest,
        }
    }

    fn announce(&mut self, prefixes: &[Prefix]) -> RawPacket {
        self.counter += 1;
        depot_announce_with_via(
            self.id,
            self.epoch,
            self.counter,
            self.newest,
            prefixes,
            &empty_path(),
            &empty_path(),
        )
    }

    fn list_reply(&self, tag: [u8; 4], store: &[Prefix], since: u32, max: u8) -> RawPacket {
        depot_list_reply(self.id, self.epoch, tag, store, since, max)
    }
}

/// Worst-case session harness: no persistent harness buffers beyond the
/// member itself, so the allocator sees pages only for member state and
/// short-lived replies.
pub struct WorstSession {
    pub m: Member,
    rng: Xorshift,
    mono: Millis,
    pub message_events: usize,
    pub fetched_held_window: bool,
}

impl WorstSession {
    pub fn new(limits: MemberLimits, seed: u64) -> Self {
        let mut cfg = MemberConfig::new(keys(), PREFIX, MemberTerms::open(&SESSION_DEPOTS));
        cfg.limits = limits;
        cfg.outbox_timers.check0 = 24 * 3_600_000;
        let mut s = Self {
            m: Member::new(cfg),
            rng: Xorshift(seed),
            mono: 1000,
            message_events: 0,
            fetched_held_window: false,
        };
        let now = s.now();
        s.m.start(now, &mut s.rng).unwrap();
        for _ in 0..100 {
            let Some(o) = s.m.poll_output() else {
                break;
            };
            if let MemberOutput::Persist { .. } = o {
                s.m.persist_done(s.now(), true);
            }
        }
        s
    }

    fn now(&self) -> Now {
        Now::new(self.mono, Some(WALL0 + (self.mono / 1000) as u32))
    }

    fn feed_bytes(&mut self, bytes: &[u8]) {
        let now = self.now();
        assert!(self.m.on_rx(now, bytes, &mut self.rng));
    }

    fn feed(&mut self, raw: &RawPacket) {
        let bytes = raw.encode().unwrap();
        self.feed_bytes(&bytes);
    }

    fn drain(
        &mut self,
        depots: &mut [WorstDepot; 4],
        store: &[Prefix],
        window: &[Prefix],
        answer_lists: bool,
    ) {
        for _ in 0..100_000 {
            let mut any = false;
            while let Some(o) = self.m.poll_output() {
                any = true;
                match o {
                    MemberOutput::Event(MemberEvent::Message { .. }) => {
                        self.message_events += 1;
                    }
                    MemberOutput::Event(_) => {}
                    MemberOutput::Persist { .. } => {
                        self.m.persist_done(self.now(), true);
                    }
                }
            }
            let now = self.now();
            if let Some(t) = self.m.poll_transmit(now) {
                any = true;
                let raw = RawPacket::decode(&t.raw).unwrap();
                if let Some(h) = t.handle {
                    self.m.transmitted(now, h, &mut self.rng);
                }
                if raw.payload_type == PT_RAW_CUSTOM
                    && let Some((id, hdr, req)) = decode_session_request(&raw)
                {
                    match req.op {
                        Op::Get { prefixes } => {
                            if prefixes.iter().any(|p| window.contains(p)) {
                                self.fetched_held_window = true;
                            }
                        }
                        Op::List { since, max } if answer_lists => {
                            let reply = depots
                                .iter()
                                .find(|d| d.id == id)
                                .map(|d| d.list_reply(hdr.n, store, since, max));
                            if let Some(reply) = reply {
                                let now = self.now();
                                let bytes = reply.encode().unwrap();
                                assert!(self.m.on_rx(now, &bytes, &mut self.rng));
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !any {
                break;
            }
        }
    }

    pub fn run(&mut self, inputs: &WorstInputs) {
        let window = &inputs.prefixes[236..300];
        let mut depots = [
            WorstDepot::new(0, 300),
            WorstDepot::new(1, 300),
            WorstDepot::new(2, 300),
            WorstDepot::new(3, 300),
        ];
        for bytes in &inputs.regular {
            self.mono += 1000;
            let now = self.now();
            self.m.tick(now, &mut self.rng);
            self.feed_bytes(bytes);
            self.drain(&mut depots, &inputs.prefixes, window, false);
        }
        for pieces in &inputs.long_complete {
            for bytes in pieces {
                self.feed_bytes(bytes);
                self.drain(&mut depots, &inputs.prefixes, window, false);
            }
        }
        for bytes in &inputs.long_partial {
            self.feed_bytes(bytes);
            self.drain(&mut depots, &inputs.prefixes, window, false);
        }
        for k in 0..32u32 {
            let mut text = alloc::format!("own {k:02} ");
            while text.len() < 101 {
                text.push('z');
            }
            let now = self.now();
            let id = self.m.send(now, &text, &mut self.rng).unwrap().unwrap();
            let _ = id;
            self.drain(&mut depots, &inputs.prefixes, window, true);
        }
        for k in 0..4 {
            let last16 = &inputs.prefixes[inputs.prefixes.len() - 16..];
            let ann = depots[k].announce(last16);
            self.feed(&ann);
            for _ in 0..300 {
                self.drain(&mut depots, &inputs.prefixes, window, true);
                if self.m.sync_state(SESSION_DEPOTS[k]) == Some(SyncState::Idle) {
                    break;
                }
                self.mono += 1000;
                let now = self.now();
                self.m.tick(now, &mut self.rng);
            }
            assert_eq!(self.m.sync_state(SESSION_DEPOTS[k]), Some(SyncState::Idle));
        }
        for k in 0..4 {
            for p in 0..8u8 {
                let via = Path::from_wire(0x01, &[p + 1]).unwrap();
                depots[k].counter += 1;
                let ann = depot_announce_with_via(
                    depots[k].id,
                    depots[k].epoch,
                    depots[k].counter,
                    300,
                    &[],
                    &via,
                    &empty_path(),
                );
                self.feed(&ann);
                self.drain(&mut depots, &inputs.prefixes, window, false);
            }
            for n in 0..4u8 {
                let mut pre: heapless::Vec<Prefix, 16> = heapless::Vec::new();
                for j in 0..16u8 {
                    let _ = pre.push(Prefix([0xa0 | k as u8, n, j, 0x5a]));
                }
                let ann = depots[k].announce(&pre);
                self.feed(&ann);
                self.drain(&mut depots, &inputs.prefixes, window, false);
            }
        }
    }
}
