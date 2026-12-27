//! Ties TLS plaintext to the packets that carried it, through the connection
//! id (`conn_id`) both carry.

use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use plain::Plain;

use crate::network::types;
use crate::network::types::{conn_kind_t, event_type, packet_dir, tls_op};

/// Most packets one direction keeps waiting for a match, about 1.6 MB. TC
/// captures every TCP connection, and those without a probed TLS library never
/// get a match: without a limit their packets would pile up.
const MAX_QUEUED_PACKETS: usize = 1000;

unsafe impl Plain for types::tc_data_event_t {}
unsafe impl Plain for types::tls_data_event_t {}

impl types::tc_data_event_t {
    /// Number of TCP payload bytes in the packet, from its IP and TCP headers.
    /// `length` can't tell: it counts the headers and Ethernet padding, and is
    /// capped at `MAX_PACKET_LEN`. Call it only when `has_seq` is 1, which means
    /// `tcp_seq()` (tc_monitor.bpf.c) found Ethernet, IPv4 or IPv6, then TCP.
    pub fn payload_len(&self) -> u32 {
        const ETH_LEN: usize = 14;
        let data = &self.data;
        let be16 = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]) as u32;

        // ip_total: the IP header and everything after it.
        let (ip_header, mut ip_total) = if data[ETH_LEN] >> 4 == 4 {
            ((data[ETH_LEN] & 0x0f) as u32 * 4, be16(ETH_LEN + 2))
        } else {
            // IPv6's length field doesn't count its own 40-byte header.
            match be16(ETH_LEN + 4) {
                0 => (40, 0),
                len => (40, 40 + len),
            }
        };
        if ip_total == 0 {
            // Over 64 KB (segmentation offload): the field can't hold the size.
            // What was captured is only a lower bound, but it isn't 0.
            ip_total = self.length.saturating_sub(ETH_LEN as u32);
        }
        let tcp = ETH_LEN + ip_header as usize;
        let tcp_header = (data[tcp + 12] >> 4) as u32 * 4;
        ip_total.saturating_sub(ip_header + tcp_header)
    }

    /// The seq just after the packet's last payload byte.
    pub fn end_seq(&self) -> u32 {
        self.seq.wrapping_add(self.payload_len())
    }
}

/// Lets `four_tuple_t` be a `HashMap` key: the generated type derives neither
/// `Eq` nor `Hash`. Both use every field but `_pad`.
impl PartialEq for types::four_tuple_t {
    fn eq(&self, other: &Self) -> bool {
        tuple_key(self) == tuple_key(other)
    }
}
impl Eq for types::four_tuple_t {}
impl Hash for types::four_tuple_t {
    fn hash<H: Hasher>(&self, state: &mut H) {
        tuple_key(self).hash(state);
    }
}

/// One direction of a TCP connection: its packets and TLS events waiting to be
/// matched, both in TCP sequence order. TCP can deliver incoming packets out of
/// order, so those must be inserted by seq.
#[derive(Default)]
struct Direction {
    /// TCP packets from `rb` that haven't been matched yet, lowest seq first.
    tc_data_events: VecDeque<types::tc_data_event_t>,
    /// TLS events from `events` that haven't been matched yet, oldest first.
    /// The front one can be matched once the one after it arrives, because
    /// that one's seq is where the front one's bytes end.
    tls_data_events: VecDeque<types::tls_data_event_t>,
}

impl Direction {
    /// Puts `packet` in the packet queue at its place in sequence order. Drops
    /// it if a queued packet with the same seq already has all its bytes (a
    /// retransmit). When the queue is over `MAX_QUEUED_PACKETS`, the oldest packet
    /// (lowest seq) is dropped.
    fn insert_packet(&mut self, packet: types::tc_data_event_t) {
        let queue = &mut self.tc_data_events;
        // Packets nearly always arrive in order, so search from the back.
        let mut at = queue.len();
        while at > 0 && (queue[at - 1].seq.wrapping_sub(packet.seq) as i32) > 0 {
            at -= 1;
        }
        if at > 0
            && queue[at - 1].seq == packet.seq
            && queue[at - 1].payload_len() >= packet.payload_len()
        {
            return;
        }
        queue.insert(at, packet);
        if queue.len() > MAX_QUEUED_PACKETS {
            queue.pop_front();
        }
    }
}

/// One TCP connection. Each direction numbers its bytes separately, so seqs of
/// one are never compared with seqs of the other.
#[derive(Default)]
struct Connection {
    /// Outgoing packets (`PACKET_DIR_EGRESS`) and PR_Writes (`TLS_OP_WRITE`).
    egress: Direction,
    /// Incoming packets (`PACKET_DIR_INGRESS`) and PR_Reads (`TLS_OP_READ`).
    ingress: Direction,
}

/// A TLS event and the packets that carried it. The callbacks only build
/// these; a separate function prints or analyzes them.
pub struct Matched {
    /// The plaintext.
    pub tls: types::tls_data_event_t,
    /// In sequence order. The first and last can also hold bytes of the
    /// neighbouring events.
    pub packets: Vec<types::tc_data_event_t>,
}

/// What the two callbacks share: every connection's waiting packets and
/// writes. It plays the role of C's `void *ctx`.
#[derive(Default)]
pub struct PlaintextState {
    /// One entry per TCP connection, by `conn_id.cookie` (records with kind
    /// `CONN_KIND_TCP_COOKIE`). The first packet or write with a new cookie
    /// creates it; it should be removed when that connection closes.
    connections: HashMap<u64, Connection>,
    /// Tuple (`conn_id.tuple.tuple`) -> cookie, filled from records that have
    /// both (kind `CONN_KIND_TCP_COOKIE`). Finds the connection of an ingress
    /// packet that has only a tuple (kind `CONN_KIND_TUPLE`). An entry should
    /// be removed when its connection closes: a later one can reuse the tuple.
    tuple_to_cookie: HashMap<types::four_tuple_t, u64>,
    /// Finished matches, oldest first. The callbacks push to it; the function
    /// that prints or analyzes them pops from it after each `ring.poll()`.
    pub matched: VecDeque<Matched>,
    /// TCP packets with no payload (SYN, ACK, FIN, RST), in the order TC saw
    /// them. They carry no TLS bytes, so they're never matched. A FIN that
    /// carries data goes to its connection's queue instead.
    pub control: VecDeque<types::tc_data_event_t>,
}

/// The fields of a tuple that decide whether two are the same.
fn tuple_key(t: &types::four_tuple_t) -> (u8, u8, [u8; 16], [u8; 16], u16, u16) {
    (t.family, t.l4proto, t.saddr, t.daddr, t.sport, t.dport)
}

/// Pops `dir`'s front TLS event and pushes it to `matched`, together with the
/// packets that carried its ciphertext.
/// That event's bytes run from its own seq up to `end`, the seq of the event
/// after it. A packet's bytes run from its seq to its seq + TCP payload length,
/// and need not start or stop where an event does. Going through the front of
/// `dir.tc_data_events`:
/// - a packet that ends at or before the event's seq carries bytes no known
///   event produced (the TLS handshake, an alert, a retransmit, traffic from
///   before sonde started): it's dropped;
/// - a packet that overlaps the event's range and ends at or before `end` is
///   moved to the match;
/// - a packet that overlaps the range but goes past `end` also holds the start
///   of the next event: the match gets a copy and the packet stays queued;
/// - a packet that starts at or past `end` belongs to a later event: it stays
///   queued.
/// Compare with wrapping subtraction, because seq wraps past 2^32. Call it
/// only once a packet that reaches `end` or starts past it has arrived, so that
/// none of the event's packets are still on their way.
fn match_traffic_data(dir: &mut Direction, end: u32, matched: &mut VecDeque<Matched>) {
    /*front event: seq 1000,  end = 5000

    queue before:  [900] [1000] [2400] [3800] [5000]
    returned:            [1000] [2400] [3800]
    queue after:                              [5000]
    */
    // Removed from the queue: the match owns it, and the next event becomes the front.
    let tls_data = match dir.tls_data_events.pop_front() {
        Some(p) => p,
        None => return,
    };

    let start = tls_data.attr.seq;
    // a <= b, for seqs that can wrap.
    let le = |a: u32, b: u32| b.wrapping_sub(a) as i32 >= 0;

    // Overlaps [start, end): starts before `end` and ends after `start`.
    let matched_tc = dir.tc_data_events.iter()
        .filter(|p| !le(end, p.seq) && !le(p.end_seq(), start))
        .copied()
        .collect();
    
    // Keep only the packets that go past `end`: the next event needs them.
    dir.tc_data_events.retain(|p| !le(p.end_seq(), end));
    matched.push_back(Matched { tls: tls_data, packets: matched_tc });
}

/// Callback for `rb`: `data` is one `struct tc_data_event_t`. Queues the packet
/// in its connection, or in `state.control` if it has no TCP payload.
/// Drops packets that aren't TCP, and data packets that can't be tied to a
/// connection. Always returns 0, to keep polling: one bad record is no reason to stop.
pub fn handle_tc_data_event(state: &mut PlaintextState, data: &[u8]) -> i32 {
    let tc_data_event = match plain::from_bytes::<types::tc_data_event_t>(data) {
        Ok(p) => p,
        Err(_) => return 0,
    };
    // Not TCP.
    if tc_data_event.has_seq == 0 {
        return 0;
    }

    // ACK, SYN, FIN, RST. Before the cookie lookup, which would drop those of a
    // connection not known yet (the first SYN of an incoming one).
    let has_payload = tc_data_event.payload_len() > 0;
    if !has_payload {
        state.control.push_back(*tc_data_event);
    }

    let conn_id = &tc_data_event.conn_id;
    let tuple = conn_id.tuple.tuple;
    let cookie = match conn_kind_t(conn_id.kind) {
        conn_kind_t::CONN_KIND_TCP_COOKIE => {
            // Before the payload check below: an ACK has no payload, but it
            // teaches the tuple as well as any other packet.
            state.tuple_to_cookie.insert(tuple, conn_id.cookie);
            conn_id.cookie
        }
        conn_kind_t::CONN_KIND_TUPLE => match state.tuple_to_cookie.get(&tuple) {
            Some(&cookie) => cookie,
            // No record with both the tuple and the cookie seen yet.
            None => return 0,
        },
        _ => return 0,
    };

    // Already in state.control: no TLS bytes to match.
    if !has_payload {
        return 0;
    }

    let conn = state.connections.entry(cookie).or_default();
    let dir = match packet_dir(tc_data_event.direction as u32) {
        packet_dir::PACKET_DIR_EGRESS => &mut conn.egress,
        packet_dir::PACKET_DIR_INGRESS => &mut conn.ingress,
        _ => return 0,
    };
    dir.insert_packet(*tc_data_event);
    0
}

/// Callback for `events`: `data` is one `struct tls_data_event_t`. Queues the
/// event in its connection and direction.
/// Always returns 0, to keep polling.
pub fn handle_tls_data_event(state: &mut PlaintextState, data: &[u8]) -> i32 {
    let tls_data_event = match plain::from_bytes::<types::tls_data_event_t>(data) {
        Ok(t) => t,
        Err(_) => return 0,
    };
    let attr = &tls_data_event.attr;
    // TLS events always have a cookie: the kernel side drops the others.
    if event_type(attr.hdr.r#type) != event_type::EVENT_TLS_DATA
        || conn_kind_t(attr.conn_id.kind) != conn_kind_t::CONN_KIND_TCP_COOKIE
    {
        return 0;
    }

    let cookie = attr.conn_id.cookie;
    state.tuple_to_cookie.insert(attr.conn_id.tuple.tuple, cookie);

    let conn = state.connections.entry(cookie).or_default();
    let dir = match tls_op(attr.op as u32) {
        tls_op::TLS_OP_WRITE => &mut conn.egress,
        tls_op::TLS_OP_READ => &mut conn.ingress,
         _ => return 0,
    };
    // Kept even if data_len is 0 (the plaintext couldn't be copied): its seq
    // still marks where the event before it ends.
    dir.tls_data_events.push_back(*tls_data_event);
    0
}
