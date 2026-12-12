// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod errors;
pub mod handshake;
pub mod rate_limiter;

mod session;
mod timers;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::timers::{TimerName, Timers};
use crate::x25519;

use std::collections::VecDeque;
use std::convert::{TryFrom, TryInto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions, index is session id modulo N_SESSIONS
    sessions: [Option<session::Session>; N_SESSIONS],
    /// Id of the session to send in. The peer has shown that it holds the keys of this
    /// session, with a handshake response or with a data packet. None until it has.
    current: Option<usize>,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    rate_limiter: Arc<RateLimiter>,
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

const HANDSHAKE_INIT_SZ: usize = 148;
const HANDSHAKE_RESP_SZ: usize = 92;
const COOKIE_REPLY_SZ: usize = 64;
const DATA_OVERHEAD_SZ: usize = 32;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

impl Tunn {
    #[inline(always)]
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().unwrap());

        Ok(match (packet_type, src.len()) {
            (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(HandshakeInit {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[8..40])
                    .expect("length already checked above"),
                encrypted_static: &src[40..88],
                encrypted_timestamp: &src[88..116],
            }),
            (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(HandshakeResponse {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                receiver_idx: u32::from_le_bytes(src[8..12].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[12..44])
                    .expect("length already checked above"),
                encrypted_nothing: &src[44..60],
            }),
            (COOKIE_REPLY, COOKIE_REPLY_SZ) => Packet::PacketCookieReply(PacketCookieReply {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                nonce: &src[8..32],
                encrypted_cookie: &src[32..64],
            }),
            (DATA, DATA_OVERHEAD_SZ..=std::usize::MAX) => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                counter: u64::from_le_bytes(src[8..16].try_into().unwrap()),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }

        match packet[0] >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_DST_IP_OFF..IPV4_DST_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_DST_IP_OFF..IPV6_DST_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            _ => None,
        }
    }

    /// Create a new tunnel using own private key and the peer public key
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        let static_public = x25519::PublicKey::from(&static_private);

        Tunn {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            ),
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
        }
    }

    /// Update the private key and clear existing sessions
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public);
        for s in &mut self.sessions {
            *s = None;
        }
    }

    // TLA-wg@42> (* encapsulate(src), where ka says that src is empty. It gives
    // TLA-wg@42>    <<x', messages, flags>>, and y is the other end. *)
    // TLA-wg@42> Encap(x0, e, ka, st, upd, y) ==
    // TLA-wg@42>   LET x == Aged(e, x0) IN
    // TLA-wg@42>   IF HasCur(x) THEN
    // TLA-wg@42>     LET S == CurS(x)
    // TLA-wg@42>         t1 == TSnt(e, x.tm, st)
    // TLA-wg@42>         t2 == IF ka THEN t1 ELSE TDsnt(e, t1, st)
    // TLA-wg@42>         x1 == [x EXCEPT !.tm = t2, !.owe = -1,
    // TLA-wg@42>                         !.unans = IF ~ka /\ x.unans < 0 THEN 0 ELSE x.unans]
    // TLA-wg@42>         d == [t |-> "data", from |-> e, ser |-> 0, sidx |-> 0, ridx |-> S.pidx,
    // TLA-wg@42>               key |-> S.key, ka |-> ka, late |-> FALSE]
    // TLA-wg@42>         kf == "keyfresh" \in FixOf(e) /\ S.ini /\ x.sto[S.id % NS] >= RKA
    // TLA-wg@42>         r == IF kf THEN FmtInit(x1, e, FALSE, st, upd) ELSE << x1, {} >>
    // TLA-wg@42>     IN << r[1], {d} \cup r[2], DataFlags(e, S, y) >>
    // TLA-wg@42>   ELSE
    // TLA-wg@42>     LET xq == IF ka THEN [x EXCEPT !.qk = TRUE]
    // TLA-wg@42>               ELSE IF x.q < QMax THEN [x EXCEPT !.q = x.q + 1,
    // TLA-wg@42>                                         !.qage = IF x.qage < 0 THEN 0 ELSE x.qage]
    // TLA-wg@42>               ELSE x
    // TLA-wg@42>         r == FmtInit(xq, e, FALSE, st, upd)
    // TLA-wg@42>     IN << r[1], r[2], {} >>
    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        self.expire_sessions();
        // Send the packet using an established session. Only the length of the packet is
        // kept, so that dst can take a handshake initiation below if the session has sent
        // REJECT_AFTER_MESSAGES messages.
        let written = self
            .current_session()
            .and_then(|session| session.format_packet_data(src, dst))
            .map(|packet| packet.len());
        if let Some(written) = written {
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if !src.is_empty() {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes += src.len();
            return TunnResult::WriteToNetwork(&mut dst[..written]);
        }

        // If there is no session, or it may send no more, queue the packet for future retry
        self.queue_packet(src);
        // Initiate a new handshake if none is in progress
        self.format_handshake_initiation(dst, false)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        let mut cookie = [0u8; COOKIE_REPLY_SZ];
        let packet = match self
            .rate_limiter
            .verify_packet(src_addr, datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                dst[..cookie.len()].copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(&mut dst[..cookie.len()]);
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            _ => unreachable!(),
        };

        self.handle_verified_packet(packet, dst)
    }

    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(p),
            Packet::PacketData(p) => self.handle_data(p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    // TLA-wg@46> (* handle_handshake_init, with the check of the timestamp. The end then
    // TLA-wg@46>    knows where the other is, as receive learns the endpoint. *)
    // TLA-wg@46> RecvInit(x, e, m, st) ==
    // TLA-wg@46>   IF m.ser <= x.lastTs THEN << x, {}, {} >>
    // TLA-wg@46>   ELSE
    // TLA-wg@46>     LET nid == Next8(x.nidx)
    // TLA-wg@46>         sl == nid % NS
    // TLA-wg@46>         S == [id |-> nid, pidx |-> m.sidx, key |-> m.key, ini |-> FALSE, rage |-> 0]
    // TLA-wg@46>     IN << [x EXCEPT !.lastTs = m.ser, !.nidx = nid, !.ep = TRUE,
    // TLA-wg@46>                     !.pv = IF "cross" \in FixOf(e) THEN x.pv
    // TLA-wg@46>                            ELSE [st |-> x.hs.st, idx |-> x.hs.idx, ser |-> x.hs.ser],
    // TLA-wg@46>                     !.hs = IF "cross" \in FixOf(e) THEN x.hs ELSE NoHs, !.cur = Forget(x, sl),
    // TLA-wg@46>                     !.ring[sl] = S, !.sto[sl] = st,
    // TLA-wg@46>                     !.gone = IF x.ring[sl].id = -1 THEN x.gone ELSE x.gone \cup {x.ring[sl].key},
    // TLA-wg@46>                     !.tm = TEst(TSnt(e, TRcv(e, x.tm, st), st), st, FALSE),
    // TLA-wg@46>                     !.owe = -1, !.unans = -1],
    // TLA-wg@46>           {[t |-> "resp", from |-> e, ser |-> m.ser, sidx |-> nid, ridx |-> m.sidx,
    // TLA-wg@46>             key |-> m.key, ka |-> FALSE, late |-> FALSE]}, {} >>
    fn handle_handshake_init<'a>(
        &mut self,
        p: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx
        );

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // Store new session in ring buffer
        let index = session.local_index();
        self.forget_current_session_in(index % N_SESSIONS);
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        Ok(TunnResult::WriteToNetwork(packet))
    }

    // TLA-wg@46> (* handle_handshake_response, then the flush of receive. *)
    // TLA-wg@46> RecvResp(x, e, m, st, y) ==
    // TLA-wg@46>   LET inSt == x.hs.st = "sent" /\ x.hs.idx = m.ridx
    // TLA-wg@46>       inPv == ~inSt /\ x.pv.st = "sent" /\ x.pv.idx = m.ridx
    // TLA-wg@46>       ok == (inSt /\ x.hs.ser = m.ser) \/ (inPv /\ x.pv.ser = m.ser)
    // TLA-wg@46>   IN
    // TLA-wg@46>   IF ~ok THEN << x, {}, IF m.ser \notin x.lostOk THEN {"lostResponse"} ELSE {} >>
    // TLA-wg@46>   ELSE
    // TLA-wg@46>     LET lidx == m.ridx
    // TLA-wg@46>         sl == lidx % NS
    // TLA-wg@46>         S == [id |-> lidx, pidx |-> m.sidx, key |-> m.key, ini |-> TRUE, rage |-> 0]
    // TLA-wg@46>         ka == [t |-> "data", from |-> e, ser |-> 0, sidx |-> 0, ridx |-> m.sidx,
    // TLA-wg@46>                key |-> m.key, ka |-> TRUE, late |-> FALSE]
    // TLA-wg@46>         \* A response is taken once, so a copy of it that the path made may be refused.
    // TLA-wg@46>         x1 == [x EXCEPT !.cur = Forget(x, sl), !.ring[sl] = S, !.sto[sl] = st, !.ep = TRUE,
    // TLA-wg@46>                         !.gone = IF x.ring[sl].id = -1 THEN x.gone ELSE x.gone \cup {x.ring[sl].key},
    // TLA-wg@46>                         !.tm = TEst(TRcv(e, x.tm, st), st, TRUE), !.unans = -1, !.owe = -1,
    // TLA-wg@46>                         !.lostOk = x.lostOk \cup {m.ser}]
    // TLA-wg@46>         x2 == [x1 EXCEPT !.cur = SetCur(x1, lidx),
    // TLA-wg@46>                          !.hs = IF inSt THEN NoHs ELSE x1.hs,
    // TLA-wg@46>                          !.pv = IF inPv THEN NoPv ELSE x1.pv]
    // TLA-wg@46>         f == Flush(x2, e, st, y)
    // TLA-wg@46>     IN << f[1], {ka} \cup f[2], DataFlags(e, S, y) \cup f[3] >>
    fn handle_handshake_response<'a>(
        &mut self,
        p: HandshakeResponse,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;

        // A new session has sent nothing, so it can send the keepalive
        let keepalive_packet = session
            .format_packet_data(&[], dst)
            .expect("a new session sends");
        // Store new session in ring buffer
        let l_idx = session.local_index();
        let index = l_idx % N_SESSIONS;
        self.forget_current_session_in(index);
        self.sessions[index] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);

        tracing::debug!("Sending keepalive");

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: PacketCookieReply,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// The session that `current` names, while the ring still holds it.
    ///
    /// The session in the slot of `current` can be another one. A slot is taken by id
    /// modulo N_SESSIONS, so the session of a later handshake initiation that we
    /// answered can have replaced the current one. The peer has not shown that it holds
    /// the keys of that session, and may never do so.
    pub(super) fn current_session(&self) -> Option<&session::Session> {
        let current = self.current?;
        self.sessions[current % N_SESSIONS]
            .as_ref()
            .filter(|session| session.local_index() == current)
    }

    /// Forget the current session if its slot of the ring is this one. The caller is
    /// about to put another session there.
    ///
    /// `current` names a session by its id, and an id comes again after 256
    /// handshakes. The session that has it then is another one, which the peer may
    /// not have confirmed.
    pub(super) fn forget_current_session_in(&mut self, slot: usize) {
        if self
            .current
            .is_some_and(|current| current % N_SESSIONS == slot)
        {
            self.current = None;
        }
    }

    // TLA-wg@30> HasCur(x) == x.cur >= 0 /\ x.ring[x.cur % NS].id = x.cur      \* current_session()
    // TLA-wg@30> CurS(x) == x.ring[x.cur % NS]
    // TLA-wg@30> Holds(y, k) == \E sl \in Slots : y.ring[sl].key = k
    // TLA-wg@30> (* A session that takes the place of the current one ends it. *)
    // TLA-wg@30> Forget(x, sl) == IF x.cur >= 0 /\ x.cur % NS = sl THEN -1 ELSE x.cur
    // TLA-wg@30> (* set_current_session; a smaller age is a later stamp *)
    // TLA-wg@30> SetCur(x, new) ==
    // TLA-wg@30>   IF x.cur = new THEN x.cur
    // TLA-wg@30>   ELSE IF ~HasCur(x) \/ x.sto[new % NS] <= x.sto[x.cur % NS] THEN new
    // TLA-wg@30>   ELSE x.cur
    /// Update the index of the currently used session, if needed
    fn set_current_session(&mut self, new_idx: usize) {
        if self.current == Some(new_idx) {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        let is_newer = match self.current_session() {
            Some(current) => {
                self.timers.session_timers[new_idx % N_SESSIONS]
                    >= self.timers.session_timers[current.local_index() % N_SESSIONS]
            }
            None => true,
        };
        if is_newer {
            self.current = Some(new_idx);
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    // TLA-wg@46> (* handle_data, then the flush of receive. *)
    // TLA-wg@46> RecvData(x0, e, m, st, y) ==
    // TLA-wg@46>   LET x == Aged(e, x0)
    // TLA-wg@46>       sl == m.ridx % NS
    // TLA-wg@46>       S == x.ring[sl]
    // TLA-wg@46>   IN
    // TLA-wg@46>   IF S.id = -1 \/ S.key # m.key THEN Unknown(x, e, st)
    // TLA-wg@46>   ELSE
    // TLA-wg@46>     LET t1 == TRcv(e, x.tm, st)
    // TLA-wg@46>         t2 == IF m.ka THEN t1 ELSE TDrcv(e, t1, st)
    // TLA-wg@46>         nc == SetCur(x, m.ridx)
    // TLA-wg@46>         \* With "confirm", the end's handshake ends when the first data of the peer
    // TLA-wg@46>         \* comes in a session that the peer began. It moves to the place of the one
    // TLA-wg@46>         \* before.
    // TLA-wg@46>         conf == "confirm" \in FixOf(e) /\ x.cur # m.ridx /\ nc = m.ridx /\ x.hs.st = "sent"
    // TLA-wg@46>         x1 == [x EXCEPT !.cur = nc, !.tm = t2, !.unans = -1, !.ep = TRUE,
    // TLA-wg@46>                         !.owe = IF ~m.ka /\ x.owe < 0 THEN 0 ELSE x.owe,
    // TLA-wg@46>                         !.hs = IF conf THEN NoHs ELSE x.hs,
    // TLA-wg@46>                         !.pv = IF conf THEN [st |-> x.hs.st, idx |-> x.hs.idx, ser |-> x.hs.ser]
    // TLA-wg@46>                                ELSE x.pv,
    // TLA-wg@46>                         !.lostOk = IF conf /\ x.pv.st = "sent" THEN x.lostOk \cup {x.pv.ser}
    // TLA-wg@46>                                    ELSE x.lostOk]
    // TLA-wg@46>         f == Flush(x1, e, st, y)
    // TLA-wg@46>     IN << f[1], f[2], (IF S.rage > RJ THEN {"lateRecv"} ELSE {}) \cup f[3] >>
    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(
        &mut self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = packet.receiver_idx as usize;
        let idx = r_idx % N_SESSIONS;

        self.expire_sessions();
        // Get the (probably) right session
        let decapsulated_packet = {
            let session = self.sessions[idx].as_ref();
            let session = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                WireGuardError::NoCurrentSession
            })?;
            session.receive_packet_data(packet, dst)?
        };

        let was_current = self.current == Some(r_idx);
        self.set_current_session(r_idx);
        if !was_current && self.current == Some(r_idx) {
            // The peer has confirmed a session that it began, which ends a handshake as
            // a response does.
            self.handshake.stop_initiation();
        }

        self.timer_tick(TimerName::TimeLastPacketReceived);

        Ok(self.validate_decapsulated_packet(decapsulated_packet))
    }

    // TLA-wg@40> (* format_handshake_initiation(force). It gives <<x', messages>>. upd
    // TLA-wg@40>    says whether it runs in update_timers, at the tick itself. *)
    // TLA-wg@40> FmtInit(x, e, force, st, upd) ==
    // TLA-wg@40>   IF x.hs.st = "sent" /\ ~force THEN <<x, {}>>
    // TLA-wg@40>   ELSE IF "limit" \in FixOf(e) /\ x.lia < RT THEN <<x, {}>>
    // TLA-wg@40>   ELSE
    // TLA-wg@40>     LET t1 == IF x.hs.st = "expired" THEN TClear(x.tm, st) ELSE x.tm
    // TLA-wg@40>         t2 == IF x.hs.st # "sent" THEN [t1 EXCEPT !.hst = st] ELSE t1
    // TLA-wg@40>         nid == Next8(x.nidx)
    // TLA-wg@40>         n == x.ser + 1
    // TLA-wg@40>     IN << [x EXCEPT !.nidx = nid, !.ser = n,
    // TLA-wg@40>                     !.lostOk = IF x.pv.st = "sent" THEN x.lostOk \cup {x.pv.ser} ELSE x.lostOk,
    // TLA-wg@40>                     !.pv = [st |-> x.hs.st, idx |-> x.hs.idx, ser |-> x.hs.ser],
    // TLA-wg@40>                     !.hs = [st |-> "sent", idx |-> nid, ser |-> n,
    // TLA-wg@40>                             age |-> IF upd THEN 0 ELSE -1],
    // TLA-wg@40>                     !.tm = TSnt(e, t2, st), !.owe = -1, !.lia = 0,
    // TLA-wg@40>                     !.fast = x.fast \/ x.lia < RT - 1],
    // TLA-wg@40>           {[t |-> "init", from |-> e, ser |-> n, sidx |-> nid, ridx |-> 0,
    // TLA-wg@40>             key |-> <<e, n>>, ka |-> FALSE, late |-> FALSE]} >>
    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    ///
    /// No initiation is sent within REKEY_TIMEOUT of the last one, and the result is then Done.
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        // WireGuard sends at most one initiation per REKEY_TIMEOUT, so that a peer that
        // loses its session, or a tunnel that has a burst of packets, does not bring a
        // burst of handshakes.
        if self.handshake.initiation_too_soon() {
            return TunnResult::Done;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> TunnResult<'a> {
        let (computed_len, src_ip_address) = match packet.len() {
            0 => return TunnResult::Done, // This is keepalive, and not an error
            _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize,
                    IpAddr::from(addr_bytes),
                )
            }
            _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(addr_bytes),
                )
            }
            _ => return TunnResult::Err(WireGuardError::InvalidPacket),
        };

        if computed_len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }

        self.timer_tick(TimerName::TimeLastDataPacketReceived);
        self.rx_bytes += computed_len;

        match src_ip_address {
            IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
            IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
        }
    }

    /// Get a packet from the queue, and try to encapsulate it
    fn send_queued_packet<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(packet) = self.dequeue_packet() {
            match self.encapsulate(&packet, dst) {
                TunnResult::Err(_) => {
                    // On error, return packet to the queue
                    self.requeue_packet(packet);
                }
                r => return r,
            }
        }
        TunnResult::Done
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_back(packet.to_vec());
        }
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: Vec<u8>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_front(packet);
        }
    }

    fn dequeue_packet(&mut self) -> Option<Vec<u8>> {
        self.packet_queue.pop_front()
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current.unwrap_or_default();

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mock-instant")]
    use crate::noise::timers::{REKEY_AFTER_TIME, REKEY_TIMEOUT};

    use super::*;
    use rand_core::{OsRng, RngCore};

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new(my_secret_key, their_public_key, None, None, my_idx, None);

        let their_tun = Tunn::new(their_secret_key, my_public_key, None, None, their_idx, None);

        (my_tun, their_tun)
    }

    /// Lets `tun` send a handshake initiation at once. WireGuard sends one per
    /// REKEY_TIMEOUT at the most, and a test that is not about that skips the wait.
    fn skip_initiation_wait(tun: &mut Tunn) {
        tun.handshake.forget_last_initiation();
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        skip_initiation_wait(tun);
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let handshake_init = if let TunnResult::WriteToNetwork(sent) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let handshake_resp = if let TunnResult::WriteToNetwork(sent) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let keepalive = if let TunnResult::WriteToNetwork(sent) = keepalive {
            sent
        } else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    /// `initiator` begins a handshake, which `responder` answers. The response is lost,
    /// so `responder` holds a session that `initiator` has not confirmed.
    fn handshake_without_confirmation(initiator: &mut Tunn, responder: &mut Tunn) {
        // A responder takes a handshake initiation only if its timestamp is later than
        // that of the one before.
        #[cfg(feature = "mock-instant")]
        mock_instant::MockClock::advance(Duration::from_millis(1));
        skip_initiation_wait(initiator);
        let mut dst = vec![0u8; 2048];
        let init = initiator.format_handshake_initiation(&mut dst, true);
        let init = if let TunnResult::WriteToNetwork(sent) = init {
            sent
        } else {
            unreachable!();
        };
        create_handshake_response(responder, init);
    }

    /// Encapsulates a packet, which must result in a handshake initiation and not in a
    /// data packet.
    fn encapsulate_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.encapsulate(&create_ipv4_udp_packet(), &mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    /// The datagram that a call wrote to the network.
    #[cfg(feature = "mock-instant")]
    fn sent(result: TunnResult) -> Vec<u8> {
        match result {
            TunnResult::WriteToNetwork(sent) => sent.to_vec(),
            other => panic!("expected a datagram, got {:?}", other),
        }
    }

    /// Calls update_timers every 250 ms for `secs` seconds, as a program may, and returns
    /// what it wrote to the network.
    #[cfg(feature = "mock-instant")]
    fn tick_for(tun: &mut Tunn, secs: u64) -> Vec<Vec<u8>> {
        let mut out = vec![];
        for _ in 0..secs * 4 {
            mock_instant::MockClock::advance(Duration::from_millis(250));
            let mut dst = vec![0u8; 2048];
            if let TunnResult::WriteToNetwork(sent) = tun.update_timers(&mut dst) {
                out.push(sent.to_vec());
            }
        }
        out
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        mock_instant::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        mock_instant::MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::MockClock::advance(REKEY_TIMEOUT);
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn no_data_in_session_peer_did_not_confirm() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        // They answer as many handshake initiations as the ring has sessions, and we
        // complete none of them.
        for _ in 0..N_SESSIONS {
            handshake_without_confirmation(&mut my_tun, &mut their_tun);
        }
        assert!(their_tun.time_since_last_handshake().is_none());
        encapsulate_results_in_handshake(&mut their_tun);
    }

    #[test]
    fn unconfirmed_session_is_not_taken_for_current_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent_packet_buf = create_ipv4_udp_packet();

        // While their ring still holds the session that we confirmed, they send in it.
        for _ in 0..N_SESSIONS - 1 {
            handshake_without_confirmation(&mut my_tun, &mut their_tun);

            let mut my_dst = [0u8; 1024];
            let mut their_dst = [0u8; 1024];
            let data = their_tun.encapsulate(&sent_packet_buf, &mut their_dst);
            assert!(matches!(data, TunnResult::WriteToNetwork(_)));
            let data = if let TunnResult::WriteToNetwork(sent) = data {
                sent
            } else {
                unreachable!();
            };
            let data = my_tun.decapsulate(None, data, &mut my_dst);
            assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        }

        // One more session takes the slot of the session that we confirmed. They do not
        // send in that one.
        handshake_without_confirmation(&mut my_tun, &mut their_tun);
        assert!(their_tun.time_since_last_handshake().is_none());
        encapsulate_results_in_handshake(&mut their_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn time_since_last_handshake_is_of_current_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();

        mock_instant::MockClock::advance(Duration::from_secs(10));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        // This advances time by a millisecond.
        handshake_without_confirmation(&mut my_tun, &mut their_tun);

        mock_instant::MockClock::advance(Duration::from_secs(1));
        assert_eq!(
            their_tun.time_since_last_handshake(),
            Some(Duration::from_millis(11_001))
        );
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn session_id_that_comes_again_is_not_current_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        // The id of a session counts in eight bits, so the id of the session that we
        // confirmed comes again at the 256th handshake after it. They answer each of
        // these, and we complete none.
        for _ in 0..256 {
            // They answer ten handshake initiations in a second, and no more.
            mock_instant::MockClock::advance(Duration::from_secs(1));
            their_tun.update_timers(&mut dst);
            handshake_without_confirmation(&mut my_tun, &mut their_tun);
        }
        assert!(their_tun.time_since_last_handshake().is_none());
        encapsulate_results_in_handshake(&mut their_tun);
    }

    // A session whose counter has come to REJECT_AFTER_MESSAGES sends no more. The packet
    // waits for a new session, as it would without one.
    #[test]
    fn spent_session_results_in_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun
            .current_session()
            .unwrap()
            .set_sending_key_counter(session::REJECT_AFTER_MESSAGES);
        // A responder takes a handshake initiation only if its timestamp is later than
        // that of the one before.
        #[cfg(feature = "mock-instant")]
        mock_instant::MockClock::advance(Duration::from_millis(1));
        skip_initiation_wait(&mut my_tun);
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];
        let init = match my_tun.encapsulate(&create_ipv4_udp_packet(), &mut my_dst) {
            TunnResult::WriteToNetwork(init) => init.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(&init),
            Ok(Packet::HandshakeInit(_))
        ));
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        // The packet goes in the new session.
        let data = match my_tun.decapsulate(None, &[], &mut my_dst) {
            TunnResult::WriteToNetwork(data) => data,
            other => panic!("expected a data packet, got {:?}", other),
        };
        assert!(matches!(
            their_tun.decapsulate(None, data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
    }

    // The peer's handshake initiations cross ours, and we answer two of them. Our
    // handshake keeps what it holds, and we take the peer's response to ours.
    #[test]
    fn response_is_taken_after_the_peer_sent_two_initiations() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        handshake_without_confirmation(&mut their_tun, &mut my_tun);
        handshake_without_confirmation(&mut their_tun, &mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
    }

    // Our handshake initiation is lost, and we answer one of the peer's that crosses it.
    // The peer has not confirmed the session that we answered, so we go on retrying ours,
    // and the packet that waits for our handshake goes once it completes.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn initiation_is_retried_after_answering_the_peer() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        encapsulate_results_in_handshake(&mut my_tun);
        handshake_without_confirmation(&mut their_tun, &mut my_tun);
        mock_instant::MockClock::advance(REKEY_TIMEOUT);
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];
        let init = match my_tun.update_timers(&mut my_dst) {
            TunnResult::WriteToNetwork(init) => init.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(&init),
            Ok(Packet::HandshakeInit(_))
        ));
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        let data = match my_tun.decapsulate(None, &[], &mut my_dst) {
            TunnResult::WriteToNetwork(data) => data,
            other => panic!("expected a data packet, got {:?}", other),
        };
        assert!(matches!(
            their_tun.decapsulate(None, data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
    }

    /// Says whether a datagram is a handshake initiation.
    #[cfg(feature = "mock-instant")]
    fn is_initiation(datagram: &[u8]) -> bool {
        matches!(
            Tunn::parse_incoming_packet(datagram),
            Ok(Packet::HandshakeInit(_))
        )
    }

    // Our handshake initiation is lost, and we answer one of the peer's that crosses it.
    // The peer confirms the session that it began, which ends our handshake: we retry our
    // initiation no more, and keep the session past REKEY_ATTEMPT_TIME. A response to our
    // initiation that comes after that still makes a session, which becomes current.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn initiation_stops_once_the_peer_confirms_its_own_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let my_init = create_handshake_init(&mut my_tun);
        let init = create_handshake_init(&mut their_tun);
        let resp = create_handshake_response(&mut my_tun, &init);
        let keepalive = parse_handshake_resp(&mut their_tun, &resp);
        parse_keepalive(&mut my_tun, &keepalive);
        assert!(my_tun.time_since_last_handshake().is_some());
        assert!(tick_for(&mut my_tun, 90).is_empty());
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let data = sent(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut my_dst));
        assert!(matches!(
            their_tun.decapsulate(None, &data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let theirs = my_tun.current;
        let resp = create_handshake_response(&mut their_tun, &my_init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert!(my_tun.current.is_some());
        assert_ne!(my_tun.current, theirs);
    }

    // We begin a rekey and lose the initiation, while the peer's data goes on coming in
    // the session that the rekey replaces. That data ends no handshake, so we retry the
    // initiation every REKEY_TIMEOUT and begin no other.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn rekey_is_retried_while_data_comes_in_the_current_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let packet = create_ipv4_udp_packet();
        tick_for(&mut my_tun, REKEY_AFTER_TIME.as_secs());
        sent(my_tun.encapsulate(&packet, &mut my_dst));
        let mut initiations = 0;
        for _ in 0..12 {
            let data = sent(their_tun.encapsulate(&packet, &mut their_dst));
            assert!(matches!(
                my_tun.decapsulate(None, &data, &mut my_dst),
                TunnResult::WriteToTunnelV4(..)
            ));
            let out = tick_for(&mut my_tun, 1);
            initiations += out.iter().filter(|sent| is_initiation(sent)).count();
        }
        // The initiation, and its retries 5 s and 10 s after it.
        assert_eq!(initiations, 3);
    }

    // Data of an older session comes late, while our initiation waits for its response.
    // That session does not become current, so the data ends no handshake, and we retry
    // our initiation.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn initiation_is_retried_after_data_in_an_older_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let late = sent(their_tun.encapsulate(&create_ipv4_udp_packet(), &mut their_dst));
        tick_for(&mut my_tun, 1);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        let current = my_tun.current;
        create_handshake_init(&mut my_tun);
        assert!(matches!(
            my_tun.decapsulate(None, &late, &mut my_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        assert_eq!(my_tun.current, current);
        assert!(tick_for(&mut my_tun, 6)
            .iter()
            .any(|sent| is_initiation(sent)));
    }

    /// They send us data, and we answer with data. Once our answer reaches them, they owe
    /// a keepalive for it, if they send nothing more for KEEPALIVE_TIMEOUT. Returns the
    /// tunnels and our answer.
    #[cfg(feature = "mock-instant")]
    fn data_and_an_answer() -> (Tunn, Tunn, Vec<u8>) {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let packet = create_ipv4_udp_packet();
        tick_for(&mut my_tun, 1);
        tick_for(&mut their_tun, 1);
        mock_instant::MockClock::advance(Duration::from_millis(50));
        let data = sent(their_tun.encapsulate(&packet, &mut their_dst));
        assert!(matches!(
            my_tun.decapsulate(None, &data, &mut my_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let answer = sent(my_tun.encapsulate(&packet, &mut my_dst));
        (my_tun, their_tun, answer)
    }

    /// Says whether a datagram is a keepalive, which is a data message that carries nothing.
    #[cfg(feature = "mock-instant")]
    fn is_keepalive(datagram: &[u8]) -> bool {
        datagram.len() == DATA_OVERHEAD_SZ
            && matches!(
                Tunn::parse_incoming_packet(datagram),
                Ok(Packet::PacketData(_))
            )
    }

    // Our answer reaches them 5 s after their data, and they send a keepalive
    // KEEPALIVE_TIMEOUT after our answer.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_comes_keepalive_timeout_after_the_data() {
        let (_my_tun, mut their_tun, answer) = data_and_an_answer();
        let mut their_dst = [0u8; 2048];
        assert!(tick_for(&mut their_tun, 5).is_empty());
        assert!(matches!(
            their_tun.decapsulate(None, &answer, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        assert!(tick_for(&mut their_tun, 9).is_empty());
        let keepalives = tick_for(&mut their_tun, 2);
        assert_eq!(keepalives.len(), 1);
        assert!(is_keepalive(&keepalives[0]));
    }

    // Our answer reaches them after a call of update_timers, and they send a keepalive
    // KEEPALIVE_TIMEOUT after their data.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn data_after_the_last_send_in_the_next_tick_is_answered_with_a_keepalive() {
        let (_my_tun, mut their_tun, answer) = data_and_an_answer();
        let mut their_dst = [0u8; 2048];
        assert!(tick_for(&mut their_tun, 1).is_empty());
        assert!(matches!(
            their_tun.decapsulate(None, &answer, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let keepalives = tick_for(&mut their_tun, 12);
        assert_eq!(keepalives.len(), 1);
        assert!(is_keepalive(&keepalives[0]));
    }

    // Our answer reaches them before their next call of update_timers, so that their data
    // and our answer have the same stamp. They send a keepalive all the same.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn data_after_the_last_send_in_one_tick_is_answered_with_a_keepalive() {
        let (_my_tun, mut their_tun, answer) = data_and_an_answer();
        let mut their_dst = [0u8; 2048];
        mock_instant::MockClock::advance(Duration::from_millis(50));
        assert!(matches!(
            their_tun.decapsulate(None, &answer, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let keepalives = tick_for(&mut their_tun, 12);
        assert_eq!(keepalives.len(), 1);
        assert!(is_keepalive(&keepalives[0]));
    }

    // We have received nothing for longer than KEEPALIVE_TIMEOUT + REKEY_TIMEOUT, and
    // send a packet. We begin a handshake once the packet has had no answer for that long.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_packet_after_a_quiet_spell_has_time_to_be_answered() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        assert!(tick_for(&mut my_tun, 20).is_empty());
        let data = sent(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut my_dst));
        assert!(matches!(
            Tunn::parse_incoming_packet(&data),
            Ok(Packet::PacketData(_))
        ));
        assert!(tick_for(&mut my_tun, 14).is_empty());
        let late = tick_for(&mut my_tun, 1);
        assert_eq!(late.len(), 1);
        assert!(matches!(
            Tunn::parse_incoming_packet(&late[0]),
            Ok(Packet::HandshakeInit(_))
        ));
    }

    // We send a packet every second, and none has an answer. We begin a handshake once
    // the first has had no answer for KEEPALIVE_TIMEOUT + REKEY_TIMEOUT, though each
    // later one has had none for less.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn packets_with_no_answer_bring_a_handshake_15_s_after_the_first() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        let packet = create_ipv4_udp_packet();
        for _ in 0..14 {
            sent(my_tun.encapsulate(&packet, &mut my_dst));
            assert!(tick_for(&mut my_tun, 1).is_empty());
        }
        sent(my_tun.encapsulate(&packet, &mut my_dst));
        let late = tick_for(&mut my_tun, 1);
        assert_eq!(late.len(), 1);
        assert!(is_initiation(&late[0]));
    }

    // We send a packet, and the peer answers it with a keepalive alone. Any packet that
    // we receive answers ours, so we begin no handshake.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_answers_a_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        tick_for(&mut my_tun, 1);
        let data = sent(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut my_dst));
        assert!(matches!(
            their_tun.decapsulate(None, &data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let keepalives = tick_for(&mut their_tun, 9);
        assert_eq!(keepalives.len(), 1);
        assert!(is_keepalive(&keepalives[0]));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        parse_keepalive(&mut my_tun, &keepalives[0]);
        assert!(tick_for(&mut my_tun, 20).is_empty());
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_session_is_not_used_once_it_is_reject_after_time_old() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = [0u8; 2048];
        assert!(tick_for(&mut my_tun, 179).is_empty());
        assert!(matches!(
            their_tun.update_timers(&mut dst),
            TunnResult::Done
        ));
        mock_instant::MockClock::advance(Duration::from_millis(900));
        let in_time = sent(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut dst));
        // The session is REJECT_AFTER_TIME old now, and neither tunnel has called
        // update_timers since it was 179 seconds old.
        mock_instant::MockClock::advance(Duration::from_millis(100));
        let late = sent(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut dst));
        assert!(matches!(
            Tunn::parse_incoming_packet(&late),
            Ok(Packet::HandshakeInit(_))
        ));
        assert!(matches!(
            their_tun.decapsulate(None, &in_time, &mut dst),
            TunnResult::Err(WireGuardError::NoCurrentSession)
        ));
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    // We and the peer each send a handshake initiation, the two cross, and each end
    // answers the one that it receives. The peer's data comes in the session that we
    // answered while our own is as old, so that one becomes current. We send data in it,
    // and begin no handshake once it is REKEY_AFTER_TIME old: only the initiator of a
    // session rekeys it for its age, and the peer is the initiator of this one.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn responder_of_the_current_session_does_not_rekey() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let my_init = create_handshake_init(&mut my_tun);
        let their_init = create_handshake_init(&mut their_tun);
        let my_resp = create_handshake_response(&mut my_tun, &their_init);
        let their_resp = create_handshake_response(&mut their_tun, &my_init);
        parse_handshake_resp(&mut my_tun, &their_resp);
        let mine = my_tun.current;
        let their_keepalive = parse_handshake_resp(&mut their_tun, &my_resp);
        parse_keepalive(&mut my_tun, &their_keepalive);
        assert_ne!(my_tun.current, mine);
        let out = exchange_data_for(&mut my_tun, &mut their_tun, REKEY_AFTER_TIME.as_secs());
        assert!(!out.iter().any(|sent| is_initiation(sent)));
    }

    // We began the current session, and then answer a handshake initiation of the peer
    // whose response is lost. We send data in our session, and begin a handshake once it
    // is REKEY_AFTER_TIME old.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn initiator_of_the_current_session_rekeys_after_answering_the_peer() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mine = my_tun.current;
        handshake_without_confirmation(&mut their_tun, &mut my_tun);
        assert_eq!(my_tun.current, mine);
        let out = exchange_data_for(&mut my_tun, &mut their_tun, REKEY_AFTER_TIME.as_secs());
        assert!(out.iter().any(|sent| is_initiation(sent)));
    }

    /// One second on, `my_tun` sends data and the peer answers it with data. `my_tun`
    /// then calls update_timers for `secs` seconds, and this returns what it wrote to the
    /// network.
    #[cfg(feature = "mock-instant")]
    fn exchange_data_for(my_tun: &mut Tunn, their_tun: &mut Tunn, secs: u64) -> Vec<Vec<u8>> {
        assert!(tick_for(my_tun, 1).is_empty());
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let packet = create_ipv4_udp_packet();
        let data = sent(my_tun.encapsulate(&packet, &mut my_dst));
        assert!(matches!(
            their_tun.decapsulate(None, &data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let reply = sent(their_tun.encapsulate(&packet, &mut their_dst));
        assert!(matches!(
            my_tun.decapsulate(None, &reply, &mut my_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        tick_for(my_tun, secs)
    }

    // Our handshake initiation is lost, and we answer an initiation of the peer, which the
    // peer confirms. That ends our handshake. The peer sends more initiations, and their
    // responses are lost. Their sessions push the confirmed one out of the ring. The next
    // packet waits, and begins no initiation until ours is REKEY_TIMEOUT old.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn initiation_waits_for_rekey_timeout_after_a_stopped_one() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        encapsulate_results_in_handshake(&mut my_tun);
        let init = create_handshake_init(&mut their_tun);
        let resp = create_handshake_response(&mut my_tun, &init);
        let keepalive = parse_handshake_resp(&mut their_tun, &resp);
        parse_keepalive(&mut my_tun, &keepalive);
        assert!(my_tun.current_session().is_some());
        for _ in 0..N_SESSIONS {
            handshake_without_confirmation(&mut their_tun, &mut my_tun);
        }
        assert!(my_tun.current_session().is_none());
        let mut my_dst = [0u8; 2048];
        let packet = create_ipv4_udp_packet();
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut my_dst),
            TunnResult::Done
        ));
        mock_instant::MockClock::advance(REKEY_TIMEOUT - Duration::from_millis(9));
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut my_dst),
            TunnResult::Done
        ));
        mock_instant::MockClock::advance(Duration::from_millis(1));
        encapsulate_results_in_handshake(&mut my_tun);
    }
}
