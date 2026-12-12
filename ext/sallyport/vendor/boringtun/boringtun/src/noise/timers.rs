// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::errors::WireGuardError;
use crate::noise::{Tunn, TunnResult};
use std::ops::{Index, IndexMut};

use std::time::Duration;

#[cfg(feature = "mock-instant")]
use mock_instant::Instant;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

// Some constants, represent time in seconds
// https://www.wireguard.com/papers/wireguard.pdf#page=14
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum TimerName {
    /// Current time, updated each call to `update_timers`
    TimeCurrent,
    /// Time when last handshake was completed
    TimeSessionEstablished,
    /// Time the last attempt for a new handshake began
    TimeLastHandshakeStarted,
    /// Time we last received and authenticated a packet
    TimeLastPacketReceived,
    /// Time we last send a packet
    TimeLastPacketSent,
    /// Time we last received and authenticated a DATA packet
    TimeLastDataPacketReceived,
    /// Time we last send a DATA packet
    TimeLastDataPacketSent,
    /// Time we last received a cookie
    TimeCookieReceived,
    /// Time we last sent persistent keepalive
    TimePersistentKeepalive,
    Top,
}

use self::TimerName::*;

#[derive(Debug)]
pub struct Timers {
    /// Start time of the tunnel
    time_started: Instant,
    timers: [Duration; TimerName::Top as usize],
    pub(super) session_timers: [Duration; super::N_SESSIONS],
    /// Did we begin the handshake of the session in each place of the ring? Only the
    /// initiator of a session rekeys it for its age.
    session_initiators: [bool; super::N_SESSIONS],
    /// When did the first data packet come that we have not answered? It is set by a data
    /// packet that arrives and cleared by any packet that we send, so it keeps their order,
    /// which two stamps of one call of update_timers do not.
    want_keepalive_since: Option<Duration>,
    /// When did we send the first data packet that has had no answer? Any packet that we
    /// receive answers it.
    want_handshake_since: Option<Duration>,
    persistent_keepalive: usize,
    /// Should this timer call reset rr function (if not a shared rr instance)
    pub(super) should_reset_rr: bool,
}

impl Timers {
    pub(super) fn new(persistent_keepalive: Option<u16>, reset_rr: bool) -> Timers {
        Timers {
            time_started: Instant::now(),
            timers: Default::default(),
            session_timers: Default::default(),
            session_initiators: Default::default(),
            want_keepalive_since: Default::default(),
            want_handshake_since: Default::default(),
            persistent_keepalive: usize::from(persistent_keepalive.unwrap_or(0)),
            should_reset_rr: reset_rr,
        }
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    pub(super) fn clear(&mut self) {
        let now = Instant::now().duration_since(self.time_started);
        for t in &mut self.timers[..] {
            *t = now;
        }
        self.want_handshake_since = None;
        self.want_keepalive_since = None;
    }
}

impl Index<TimerName> for Timers {
    type Output = Duration;
    fn index(&self, index: TimerName) -> &Duration {
        &self.timers[index as usize]
    }
}

impl IndexMut<TimerName> for Timers {
    fn index_mut(&mut self, index: TimerName) -> &mut Duration {
        &mut self.timers[index as usize]
    }
}

impl Tunn {
    // TLA-wg@20> (* timer_tick and what it does to want_keepalive and want_handshake, and,
    // TLA-wg@20>    with "passive" and "unreplied", to want_keepalive_since and
    // TLA-wg@20>    want_handshake_since, which wksince and whsince keep as ages *)
    // TLA-wg@20> TRcv(e, t, st) == [t EXCEPT !.rcv = st, !.wka = IF "passive" \in FixOf(e) THEN t.wka ELSE TRUE,
    // TLA-wg@20>                          !.whs = FALSE, !.whsince = -1]
    // TLA-wg@20> TSnt(e, t, st) == [t EXCEPT !.snt = st, !.whs = "unreplied" \notin FixOf(e), !.wka = FALSE,
    // TLA-wg@20>                          !.wksince = -1]
    // TLA-wg@20> TDrcv(e, t, st) == [t EXCEPT !.drcv = st,
    // TLA-wg@20>                           !.wksince = IF "passive" \in FixOf(e) /\ t.wksince < 0 THEN st
    // TLA-wg@20>                                       ELSE t.wksince]
    // TLA-wg@20> TDsnt(e, t, st) == [t EXCEPT !.dsnt = st,
    // TLA-wg@20>                           !.whsince = IF "unreplied" \in FixOf(e) /\ t.whsince < 0 THEN st
    // TLA-wg@20>                                       ELSE t.whsince]
    // TLA-wg@20> TEst(t, st, i) == [t EXCEPT !.est = st, !.isI = i]
    pub(super) fn timer_tick(&mut self, timer_name: TimerName) {
        match timer_name {
            TimeLastPacketReceived => {
                self.timers.want_handshake_since = None;
            }
            TimeLastDataPacketReceived => {
                let time = self.timers[TimeCurrent];
                self.timers.want_keepalive_since.get_or_insert(time);
            }
            TimeLastPacketSent => {
                self.timers.want_keepalive_since = None;
            }
            TimeLastDataPacketSent => {
                let time = self.timers[TimeCurrent];
                self.timers.want_handshake_since.get_or_insert(time);
            }
            _ => {}
        }

        let time = self.timers[TimeCurrent];
        self.timers[timer_name] = time;
    }

    pub(super) fn timer_tick_session_established(
        &mut self,
        is_initiator: bool,
        session_idx: usize,
    ) {
        self.timer_tick(TimeSessionEstablished);
        self.timers.session_timers[session_idx % crate::noise::N_SESSIONS] =
            self.timers[TimeCurrent];
        self.timers.session_initiators[session_idx % crate::noise::N_SESSIONS] = is_initiator;
    }

    /// Did we begin the handshake of the current session? It can be another handshake than
    /// the last one that completed or that we answered.
    fn is_initiator(&self) -> bool {
        self.current_session().is_some_and(|session| {
            self.timers.session_initiators[session.local_index() % crate::noise::N_SESSIONS]
        })
    }

    // TLA-wg@20> (* clear_all *)
    // TLA-wg@20> TClear(t, st) == [t EXCEPT !.est = st, !.hst = st, !.rcv = st, !.snt = st,
    // TLA-wg@20>                    !.drcv = st, !.dsnt = st, !.pk = st, !.wka = FALSE, !.whs = FALSE,
    // TLA-wg@20>                    !.whsince = -1, !.wksince = -1]
    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    fn clear_all(&mut self) {
        for session in &mut self.sessions {
            *session = None;
        }

        self.packet_queue.clear();

        self.timers.clear();
    }

    // TLA-wg@32> (* update_session_timers: the sessions in dead go, and their places count
    // TLA-wg@32>    afresh. *)
    // TLA-wg@32> Drop(x, dead) ==
    // TLA-wg@32>   [x EXCEPT !.ring = [sl \in Slots |-> IF sl \in dead THEN NoS ELSE x.ring[sl]],
    // TLA-wg@32>             !.expd = x.expd \cup {x.ring[sl].key : sl \in {d \in dead : x.ring[d].id # -1}},
    // TLA-wg@32>             !.sto = [sl \in Slots |-> IF sl \in dead THEN 0 ELSE x.sto[sl]]]
    // TLA-wg@32> (* With "age", encapsulate and handle_data drop each session that is
    // TLA-wg@32>    REJECT_AFTER_TIME old by the clock, before they look for one. A stamp is
    // TLA-wg@32>    never later than the birth, so its age is that age or more. *)
    // TLA-wg@32> Aged(e, x) == IF "age" \in FixOf(e) THEN Drop(x, {sl \in Slots : x.sto[sl] >= RJ}) ELSE x
    /// Drops each session that is REJECT_AFTER_TIME old, so that no session of that age
    /// sends or receives. A session's birth is stamped with the time of the last call of
    /// update_timers, which is never later than the birth.
    pub(super) fn expire_sessions(&mut self) {
        let now = Instant::now().duration_since(self.timers.time_started);
        self.update_session_timers(now);
    }

    fn update_session_timers(&mut self, time_now: Duration) {
        let timers = &mut self.timers;

        for (i, t) in timers.session_timers.iter_mut().enumerate() {
            if time_now - *t >= REJECT_AFTER_TIME {
                if let Some(session) = self.sessions[i].take() {
                    tracing::debug!(
                        message = "SESSION_EXPIRED(REJECT_AFTER_TIME)",
                        session = session.receiving_index
                    );
                }
                *t = time_now;
            }
        }
    }

    // TLA-wg@48> (* update_timers, and what tick does with what it gives. *)
    // TLA-wg@48> Upd(x, e, y) ==
    // TLA-wg@48>   LET dead == {sl \in Slots : IF "age" \in FixOf(e) THEN x.sto[sl] >= RJ ELSE x.sto[sl] > RJ}
    // TLA-wg@48>       x0 == Drop(x, dead)
    // TLA-wg@48>       t == x0.tm
    // TLA-wg@48>   IN
    // TLA-wg@48>   IF x0.hs.st = "expired" THEN
    // TLA-wg@48>     IF PK(e) > 0 THEN LET r == FmtInit(x0, e, FALSE, 0, TRUE) IN << r[1], r[2], {} >>
    // TLA-wg@48>     ELSE << x0, {}, {} >>
    // TLA-wg@48>   ELSE IF x0.hs.st = "sent" THEN
    // TLA-wg@48>     IF t.hst >= RAT THEN
    // TLA-wg@48>       LET xc == [x0 EXCEPT !.hs = [NoHs EXCEPT !.st = "expired"],
    // TLA-wg@48>                            !.pv = [NoPv EXCEPT !.st = "expired"],
    // TLA-wg@48>                            !.ring = [sl \in Slots |-> NoS], !.q = 0, !.qk = FALSE,
    // TLA-wg@48>                            !.expd = x0.expd \cup {x0.ring[sl].key : sl \in {d \in Slots : x0.ring[d].id # -1}},
    // TLA-wg@48>                            !.qage = -1, !.tm = TClear(t, 0)]
    // TLA-wg@48>       IN IF PK(e) > 0 THEN LET r == FmtInit(xc, e, FALSE, 0, TRUE) IN << r[1], r[2], {} >>
    // TLA-wg@48>          ELSE << xc, {}, {} >>
    // TLA-wg@48>     ELSE IF x0.hs.age >= RT THEN
    // TLA-wg@48>       LET r == FmtInit(x0, e, TRUE, 0, TRUE) IN << r[1], r[2], {} >>
    // TLA-wg@48>     ELSE << x0, {}, {} >>
    // TLA-wg@48>   ELSE
    // TLA-wg@48>     LET ini == IF "role" \in FixOf(e) THEN HasCur(x0) /\ CurS(x0).ini ELSE t.isI
    // TLA-wg@48>         h1 == ini /\ t.est > t.dsnt /\ t.est >= RKA
    // TLA-wg@48>         h2 == ini /\ t.est > t.drcv /\ t.est >= RJ - KA - RT
    // TLA-wg@48>         c3 == IF "unreplied" \in FixOf(e) THEN t.whsince >= KA + RT
    // TLA-wg@48>               ELSE t.dsnt < t.rcv /\ t.rcv >= KA + RT
    // TLA-wg@48>         h3 == c3 /\ ("unreplied" \in FixOf(e) \/ t.whs)
    // TLA-wg@48>         hir == h1 \/ h2 \/ h3
    // TLA-wg@48>         f3 == IF h3 /\ x0.unans < KA + RT - 1 THEN {"spurious"} ELSE {}
    // TLA-wg@48>         fr == IF (h1 \/ h2) /\ HasCur(x0) /\ ~CurS(x0).ini THEN {"responderRekey"} ELSE {}
    // TLA-wg@48>         tw == [t EXCEPT !.whs = IF c3 THEN FALSE ELSE t.whs,
    // TLA-wg@48>                         !.whsince = IF c3 THEN -1 ELSE t.whsince]
    // TLA-wg@48>     IN
    // TLA-wg@48>     IF hir THEN
    // TLA-wg@48>       LET r == FmtInit([x0 EXCEPT !.tm = tw], e, TRUE, 0, TRUE) IN << r[1], r[2], f3 \cup fr >>
    // TLA-wg@48>     ELSE
    // TLA-wg@48>       LET c4 == IF "passive" \in FixOf(e) THEN t.wksince >= KA
    // TLA-wg@48>                 ELSE t.drcv < t.snt /\ t.snt >= KA
    // TLA-wg@48>           k1 == c4 /\ ("passive" \in FixOf(e) \/ t.wka)
    // TLA-wg@48>           k2 == PK(e) > 0 /\ t.pk >= PK(e)
    // TLA-wg@48>           tk == [tw EXCEPT !.wka = IF c4 THEN FALSE ELSE t.wka,
    // TLA-wg@48>                            !.wksince = IF c4 THEN -1 ELSE t.wksince,
    // TLA-wg@48>                            !.pk = IF k2 THEN 0 ELSE t.pk]
    // TLA-wg@48>           xk == [x0 EXCEPT !.tm = tk]
    // TLA-wg@48>       IN IF k1 \/ k2 THEN Encap(xk, e, TRUE, 0, TRUE, y) ELSE << xk, {}, {} >>
    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let mut handshake_initiation_required = false;
        let mut keepalive_required = false;

        let time = Instant::now();

        if self.timers.should_reset_rr {
            self.rate_limiter.reset_count();
        }

        // All the times are counted from tunnel initiation, for efficiency our timers are rounded
        // to a second, as there is no real benefit to having highly accurate timers.
        let now = time.duration_since(self.timers.time_started);
        self.timers[TimeCurrent] = now;

        self.update_session_timers(now);

        // Load timers only once:
        let session_established = self.timers[TimeSessionEstablished];
        let handshake_started = self.timers[TimeLastHandshakeStarted];
        let data_packet_received = self.timers[TimeLastDataPacketReceived];
        let data_packet_sent = self.timers[TimeLastDataPacketSent];
        let persistent_keepalive = self.timers.persistent_keepalive;

        {
            if self.handshake.is_expired() {
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            // Clear cookie after COOKIE_EXPIRATION_TIME
            if self.handshake.has_cookie()
                && now - self.timers[TimeCookieReceived] >= COOKIE_EXPIRATION_TIME
            {
                self.handshake.clear_cookie();
            }

            // All ephemeral private keys and symmetric session keys are zeroed out after
            // (REJECT_AFTER_TIME * 3) ms if no new keys have been exchanged.
            if now - session_established >= REJECT_AFTER_TIME * 3 {
                tracing::error!("CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)");
                self.handshake.set_expired();
                self.clear_all();
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            if let Some(time_init_sent) = self.handshake.timer() {
                // Handshake Initiation Retransmission
                if now - handshake_started >= REKEY_ATTEMPT_TIME {
                    // After REKEY_ATTEMPT_TIME ms of trying to initiate a new handshake,
                    // the retries give up and cease, and clear all existing packets queued
                    // up to be sent. If a packet is explicitly queued up to be sent, then
                    // this timer is reset.
                    tracing::error!("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)");
                    self.handshake.set_expired();
                    self.clear_all();
                    return TunnResult::Err(WireGuardError::ConnectionExpired);
                }

                if time_init_sent.elapsed() >= REKEY_TIMEOUT {
                    // We avoid using `time` here, because it can be earlier than `time_init_sent`.
                    // Once `checked_duration_since` is stable we can use that.
                    // A handshake initiation is retried after REKEY_TIMEOUT + jitter ms,
                    // if a response has not been received, where jitter is some random
                    // value between 0 and 333 ms.
                    tracing::warn!("HANDSHAKE(REKEY_TIMEOUT)");
                    handshake_initiation_required = true;
                }
            } else {
                if self.is_initiator() {
                    // After sending a packet, if the sender was the original initiator
                    // of the handshake and if the current session key is REKEY_AFTER_TIME
                    // ms old, we initiate a new handshake. If the sender was the original
                    // responder of the handshake, it does not re-initiate a new handshake
                    // after REKEY_AFTER_TIME ms like the original initiator does.
                    if session_established < data_packet_sent
                        && now - session_established >= REKEY_AFTER_TIME
                    {
                        tracing::debug!("HANDSHAKE(REKEY_AFTER_TIME (on send))");
                        handshake_initiation_required = true;
                    }

                    // After receiving a packet, if the receiver was the original initiator
                    // of the handshake and if the current session key is REJECT_AFTER_TIME
                    // - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT ms old, we initiate a new
                    // handshake.
                    if session_established < data_packet_received
                        && now - session_established
                            >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
                    {
                        tracing::warn!(
                            "HANDSHAKE(REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - \
                        REKEY_TIMEOUT \
                        (on receive))"
                        );
                        handshake_initiation_required = true;
                    }
                }

                // If we have sent a data packet to a given peer but have not received a
                // packet after from that peer for (KEEPALIVE + REKEY_TIMEOUT) ms,
                // we initiate a new handshake.
                if self
                    .timers
                    .want_handshake_since
                    .is_some_and(|since| now - since >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT)
                {
                    self.timers.want_handshake_since = None;
                    tracing::warn!("HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)");
                    handshake_initiation_required = true;
                }

                if !handshake_initiation_required {
                    // If a data packet has been received from a given peer, and we have sent
                    // nothing back to the given peer in the KEEPALIVE ms since, we send an empty
                    // packet.
                    if self
                        .timers
                        .want_keepalive_since
                        .is_some_and(|since| now - since >= KEEPALIVE_TIMEOUT)
                    {
                        self.timers.want_keepalive_since = None;
                        tracing::debug!("KEEPALIVE(KEEPALIVE_TIMEOUT)");
                        keepalive_required = true;
                    }

                    // Persistent KEEPALIVE
                    if persistent_keepalive > 0
                        && (now - self.timers[TimePersistentKeepalive]
                            >= Duration::from_secs(persistent_keepalive as _))
                    {
                        tracing::debug!("KEEPALIVE(PERSISTENT_KEEPALIVE)");
                        self.timer_tick(TimePersistentKeepalive);
                        keepalive_required = true;
                    }
                }
            }
        }

        if handshake_initiation_required {
            return self.format_handshake_initiation(dst, true);
        }

        if keepalive_required {
            return self.encapsulate(&[], dst);
        }

        TunnResult::Done
    }

    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        let current_session = self.current_session()?.local_index();
        let duration_since_tun_start = Instant::now().duration_since(self.timers.time_started);
        // TimeSessionEstablished is also set by a handshake that the peer began and has
        // not completed, so the time is that of the session itself.
        let duration_since_session_established =
            self.timers.session_timers[current_session % super::N_SESSIONS];

        Some(duration_since_tun_start - duration_since_session_established)
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        let keepalive = self.timers.persistent_keepalive;

        if keepalive > 0 {
            Some(keepalive as u16)
        } else {
            None
        }
    }
}
