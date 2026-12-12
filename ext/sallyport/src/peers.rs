//! This module is the WireGuard side of a tunnel. It keeps a session with
//! each peer, by boringtun, and holds the rule that says which peer a
//! packet goes to.

use crate::config::{contains, Config, Net};
use crate::keys::{self, Key};
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::fmt::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A Sender is how a datagram leaves. A tunnel gives one that writes to its
/// UDP socket, and a test gives one that keeps the datagram.
pub type Sender<'a> = &'a mut dyn FnMut(&[u8], SocketAddr);

/// The first byte of a cookie reply, which is the one message that
/// boringtun sends to a peer that has proved nothing.
const COOKIE_REPLY: u8 = 3;
/// A cookie reply is this long.
const COOKIE_REPLY_LEN: usize = 64;
/// A tunnel takes this many handshake messages from its peers in a
/// second before it asks each sender for a cookie. The device that
/// boringtun has takes as many.
const HANDSHAKES_PER_SECOND: u64 = 100;
/// Once a tunnel has taken that many in a second, it takes from one
/// source address this many more in a second, and this many at once. The
/// kernel's WireGuard has the same two numbers. A cookie shows only that
/// its sender is at the address that it gives, and each handshake message
/// costs the thread a key exchange. A peer sends one in two minutes, and
/// one in five seconds while it has no answer.
const SOURCE_PER_SECOND: u32 = 20;
const SOURCE_BURST: u32 = 5;
/// No more sources than this are counted at a time. One more is not heard
/// until another has been forgotten.
const SOURCES: usize = 4096;

/// A packet is padded to a multiple of this many bytes.
const PADDING: usize = 16;

/// The kinds of message that WireGuard has.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Initiation,
    Response,
    CookieReply,
    Data,
}

struct Peer {
    tunn: Tunn,
    public: Key,
    allowed: Vec<Net>,
    endpoint: Option<SocketAddr>,
    keepalive: bool,
}

/// What each source may still send while the tunnel is under load. The
/// count is of time. A message costs the time in which a source earns
/// one, and a source saves up no more than a burst costs.
#[derive(Default)]
struct Sources(HashMap<IpAddr, (Instant, Duration)>);

impl Sources {
    const COST: Duration = Duration::from_millis(1000 / SOURCE_PER_SECOND as u64);
    const MOST: Duration = Duration::from_millis(1000 / SOURCE_PER_SECOND as u64 * SOURCE_BURST as u64);

    /// Says whether a source may send a handshake message now, and
    /// counts the message if it may.
    fn allows(&mut self, source: IpAddr, now: Instant) -> bool {
        // A host has a whole /64 of IPv6 addresses to send from.
        let source = match source {
            IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from(u128::from(addr) & !u128::from(u64::MAX))),
            v4 => v4,
        };
        if self.0.len() >= SOURCES && !self.0.contains_key(&source) {
            return false;
        }
        let (last, saved) = self.0.entry(source).or_insert((now, Self::MOST));
        *saved = (*saved + now.saturating_duration_since(*last)).min(Self::MOST);
        *last = now;
        let allowed = *saved >= Self::COST;
        if allowed {
            *saved -= Self::COST;
        }
        allowed
    }

    /// Forgets each source that has saved up all that it may.
    fn forget(&mut self, now: Instant) {
        self.0.retain(|_, (last, saved)| *saved + now.saturating_duration_since(*last) < Self::MOST);
    }
}

/// Dropped counts the datagrams that named no peer, those that boringtun
/// refused or that one source sent too fast, the packets from a source
/// that their peer may not use, and the packets to an address that the
/// tunnel does not have.
#[derive(Debug, Default, PartialEq)]
pub struct Dropped {
    pub unknown: u64,
    pub refused: u64,
    pub disallowed: u64,
    pub foreign: u64,
}

pub struct Peers {
    secret: StaticSecret,
    public: PublicKey,
    /// The tunnel has these addresses.
    own: Vec<IpAddr>,
    list: Vec<Peer>,
    /// The limiter checks the MACs of a handshake message, and counts the
    /// messages. Every session has it too, so that all of them check a
    /// cookie against the one secret.
    limiter: Arc<RateLimiter>,
    /// `taken` counts the handshake messages that were taken since
    /// `since`, which is a second ago at the most.
    taken: u64,
    since: Instant,
    sources: Sources,
    mtu: usize,
    buf: Vec<u8>,
    /// A packet that is sent with padding is made here.
    padded: Vec<u8>,
    pub dropped: Dropped,
}

impl Peers {
    pub fn new(cfg: &Config) -> Result<Peers, String> {
        let secret = StaticSecret::from(cfg.private);
        let public = PublicKey::from(&secret);
        // A handshake message from a peer is counted twice, once in
        // receive and once by its session, so the limit is twice what is
        // meant. A message that names no peer reaches no session and is
        // counted once, so twice as many of those are taken.
        let limiter = Arc::new(RateLimiter::new(&public, 2 * HANDSHAKES_PER_SECOND));
        let mut list: Vec<Peer> = Vec::new();
        for (i, p) in cfg.peers.iter().enumerate() {
            if list.iter().any(|q| q.public == p.public) {
                return Err("two peers have the same PublicKey".into());
            }
            // boringtun puts the index in the high 24 bits of each session
            // index that it gives this peer, and peer_of reads it back.
            let (theirs, limiter) = (PublicKey::from(p.public), Some(limiter.clone()));
            // A few public keys give the same secret with every private
            // key, which is all zeros. Anyone could work out the keys of a
            // session with such a peer. boringtun does not look for them,
            // and the kernel's WireGuard fails every handshake with one.
            if !secret.diffie_hellman(&theirs).was_contributory() {
                return Err("a peer has a PublicKey that makes no secret".into());
            }
            let tunn = Tunn::new(secret.clone(), theirs, p.psk, p.keepalive, i as u32, limiter);
            let (allowed, keepalive) = (p.allowed.clone(), p.keepalive.is_some());
            list.push(Peer { tunn, public: p.public, allowed, endpoint: p.endpoint, keepalive });
        }
        Ok(Peers {
            secret,
            public,
            own: cfg.addrs.clone(),
            list,
            limiter,
            taken: 0,
            since: Instant::now(),
            sources: Sources::default(),
            mtu: cfg.mtu,
            buf: vec![0; 65536],
            padded: Vec::new(),
            dropped: Dropped::default(),
        })
    }

    /// Begins a handshake with each peer that has a keepalive and a known
    /// endpoint, as the kernel's WireGuard does when an interface comes
    /// up. boringtun would begin when the first keepalive fell due.
    pub fn start(&mut self, send: Sender) {
        for peer in self.list.iter_mut().filter(|peer| peer.keepalive) {
            let Some(to) = peer.endpoint else { continue };
            if let TunnResult::WriteToNetwork(b) = peer.tunn.format_handshake_initiation(&mut self.buf, false) {
                send(b, to);
            }
        }
    }

    /// Finds the peer that a message is from, and the kind of message
    /// that it is. A handshake initiation names its sender by static key,
    /// which takes a key exchange to read. Every other message carries a
    /// session index of ours.
    fn peer_of(&self, message: &Packet) -> Option<(usize, Kind)> {
        let (index, kind) = match message {
            Packet::HandshakeInit(p) => {
                let half = parse_handshake_anon(&self.secret, &self.public, p).ok()?;
                let i = self.list.iter().position(|q| q.public == half.peer_static_public)?;
                return Some((i, Kind::Initiation));
            }
            Packet::HandshakeResponse(p) => (p.receiver_idx, Kind::Response),
            Packet::PacketCookieReply(p) => (p.receiver_idx, Kind::CookieReply),
            Packet::PacketData(p) => (p.receiver_idx, Kind::Data),
        };
        Some(((index >> 8) as usize, kind)).filter(|(i, _)| *i < self.list.len())
    }

    /// Takes a datagram that arrived from `from`, and returns the IP
    /// packet that it carried, if it carried one that its peer may send.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, send: Sender) -> Option<Vec<u8>> {
        // A handshake message is checked before a key exchange is spent
        // on it. Its first MAC shows that the sender knows our public
        // key. When more handshake messages arrive than a second should
        // bring, the second MAC must show that the sender had a cookie
        // of us at the address that it gives, and it is sent one if not.
        let mut cookie = [0; COOKIE_REPLY_LEN];
        let message = match self.limiter.verify_packet(Some(from.ip()), datagram, &mut cookie) {
            Ok(message) => Some(message),
            Err(TunnResult::WriteToNetwork(reply)) => {
                send(reply, from);
                None
            }
            Err(_) => None,
        };
        // A sender that has a cookie can still send without end, and each
        // message that gets this far costs a key exchange. So a tunnel
        // that is under load holds each source to a rate as well.
        if let Some(Packet::HandshakeInit(_) | Packet::HandshakeResponse(_)) = message {
            self.taken += 1;
            if self.taken > HANDSHAKES_PER_SECOND && !self.sources.allows(from.ip(), Instant::now()) {
                self.dropped.refused += 1;
                return None;
            }
        }
        let Some((i, kind)) = message.and_then(|message| self.peer_of(&message)) else {
            self.dropped.unknown += 1;
            return None;
        };
        let peer = &mut self.list[i];
        let mut packet = None;
        // A peer is where its last authenticated message came from. A cookie
        // reply is the one message that is not authenticated, whichever of us
        // sends it.
        match peer.tunn.decapsulate(Some(from.ip()), datagram, &mut self.buf) {
            TunnResult::Err(_) => {
                self.dropped.refused += 1;
                return None;
            }
            TunnResult::Done => {
                if kind == Kind::Data {
                    peer.endpoint = Some(from);
                }
            }
            TunnResult::WriteToNetwork(b) => {
                send(b, from);
                if b[0] == COOKIE_REPLY {
                    return None;
                }
                peer.endpoint = Some(from);
            }
            TunnResult::WriteToTunnelV4(p, src) => {
                peer.endpoint = Some(from);
                packet = Some((p.to_vec(), IpAddr::V4(src)));
            }
            TunnResult::WriteToTunnelV6(p, src) => {
                peer.endpoint = Some(from);
                packet = Some((p.to_vec(), IpAddr::V6(src)));
            }
        }
        // boringtun holds the packets that it was given while no session
        // was up, and sends them only when asked, with an empty datagram,
        // one for each call. A session is up once the peer has answered
        // our initiation, or has sent data after its own. To ask after its
        // initiation would be too soon, and boringtun would begin a second
        // handshake for the packet that it cannot yet send.
        if let (Kind::Response | Kind::Data, Some(to)) = (kind, peer.endpoint) {
            while let TunnResult::WriteToNetwork(b) = peer.tunn.decapsulate(None, &[], &mut self.buf) {
                send(b, to);
            }
        }
        // A peer speaks only for the addresses that are routed to it: a
        // packet to such an address goes to that peer and to no other. The
        // peer's key vouches for a packet that gets this far, and the
        // packet is taken if its source is such an address. Where the
        // AllowedIPs of two peers overlap, neither can send as an address
        // that the other holds more closely.
        let (packet, src) = packet?;
        if self.route(&src) != Some(i) || self.stray(&src) {
            self.dropped.disallowed += 1;
            return None;
        }
        // The stack takes only a packet to an address of the tunnel.
        // smoltcp would answer some others, such as a SYN to a broadcast
        // address, and the answer would come from that address.
        if !Tunn::dst_address(&packet).is_some_and(|dst| self.own.contains(&dst)) {
            self.dropped.foreign += 1;
            return None;
        }
        Some(packet)
    }

    /// Finds the peer whose AllowedIPs hold the address. Where several
    /// do, the longest prefix wins, as in any routing table. If two peers
    /// have the same net, it is the later one's, as it is to the kernel's
    /// WireGuard when it is given the two in that order.
    fn route(&self, dst: &IpAddr) -> Option<usize> {
        let nets = self.list.iter().enumerate().flat_map(|(i, p)| p.allowed.iter().map(move |net| (net, i)));
        nets.filter(|(net, _)| contains(net, dst)).max_by_key(|(net, _)| net.1).map(|(_, i)| i)
    }

    /// Says whether no peer can have the address, whatever its
    /// AllowedIPs say: the tunnel has it, or it is one that no host has
    /// on a link. Linux drops a packet from most of these sources too. A
    /// peer that is a gateway has every address in its AllowedIPs. Some
    /// programs trust what comes from the loopback address, and they
    /// must not hear that peer there.
    fn stray(&self, src: &IpAddr) -> bool {
        self.own.contains(src)
            || match src {
                IpAddr::V4(src) => {
                    src.is_loopback() || src.is_multicast() || src.is_broadcast() || src.is_unspecified()
                }
                IpAddr::V6(src) => {
                    src.is_loopback() || src.is_multicast() || src.is_unspecified() || src.to_ipv4_mapped().is_some()
                }
            }
    }

    /// Says whether some peer takes packets for the address, and can
    /// have it. A tunnel drops what comes from an address that no peer
    /// can have, so no answer from one would be heard.
    pub fn reaches(&self, dst: &IpAddr) -> bool {
        self.route(dst).is_some() && !self.stray(dst)
    }

    /// Sends an IP packet to the peer that takes its destination. A packet
    /// for no peer is dropped, and so is one for a peer that we cannot
    /// reach until it speaks first.
    pub fn send(&mut self, packet: &[u8], send: Sender) {
        let Some(i) = Tunn::dst_address(packet).and_then(|dst| self.route(&dst)) else { return };
        let peer = &mut self.list[i];
        let Some(to) = peer.endpoint else { return };
        // WireGuard pads a packet with zeros to a multiple of 16 bytes,
        // though to no more than the MTU, so that the length of a
        // datagram says less of the length of the packet. boringtun
        // leaves that to its caller. The receiver cuts the packet at the
        // length that its IP header gives.
        let length = packet.len().next_multiple_of(PADDING).min(self.mtu.max(packet.len()));
        self.padded.clear();
        self.padded.extend_from_slice(packet);
        self.padded.resize(length, 0);
        if let TunnResult::WriteToNetwork(b) = peer.tunn.encapsulate(&self.padded, &mut self.buf) {
            send(b, to);
        }
    }

    /// Runs boringtun's timers, which rekey, keep alive and retry
    /// handshakes.
    pub fn tick(&mut self, send: Sender) {
        // The limiter begins a new count once a second has passed, and so
        // does the count of what was taken.
        self.limiter.reset_count();
        let now = Instant::now();
        if now.saturating_duration_since(self.since) >= Duration::from_secs(1) {
            (self.taken, self.since) = (0, now);
        }
        self.sources.forget(now);
        for peer in &mut self.list {
            let mut due = peer.tunn.update_timers(&mut self.buf);
            // boringtun gives a handshake up when it has had no answer for
            // 90 seconds, and begins another only when it has a packet to
            // send. A peer with a keepalive is tried again at once, as
            // WireGuard proper tries it at each keepalive, so that a peer
            // that was away is found when it comes back.
            if matches!(due, TunnResult::Err(WireGuardError::ConnectionExpired)) && peer.keepalive {
                due = peer.tunn.format_handshake_initiation(&mut self.buf, false);
            }
            if let (TunnResult::WriteToNetwork(b), Some(to)) = (due, peer.endpoint) {
                send(b, to);
            }
        }
    }

    /// Writes a line for each peer: its public key, its endpoint or "-",
    /// the milliseconds since its last handshake or -1, and the bytes of
    /// the packets sent to it and received from it.
    pub fn stats(&self, out: &mut String) {
        for peer in &self.list {
            let (age, sent, received, _, _) = peer.tunn.stats();
            let endpoint = peer.endpoint.map_or("-".into(), |e| e.to_string());
            let age = age.map_or(-1, |age| age.as_millis() as i64);
            let _ = writeln!(out, "{} {endpoint} {age} {sent} {received}", keys::encode(&peer.public));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, keys};
    use std::collections::VecDeque;

    const A: &str = "10.9.0.1";
    const B: &str = "10.9.0.2";

    /// Returns a private key and its public key, in base64.
    fn key(n: u8) -> (String, String) {
        (keys::encode(&[n; 32]), keys::encode(&keys::public(&[n; 32])))
    }

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// Builds the peers of two tunnels, A and B, each of which has the
    /// other for its only peer. Only B is told where the other is.
    fn pair() -> (Peers, Peers) {
        pair_with("")
    }

    /// Builds the pair with another line in what each is told of its peer.
    fn pair_with(line: &str) -> (Peers, Peers) {
        let ((ka, pa), (kb, pb)) = (key(1), key(2));
        let a = format!(
            "[Interface]\nPrivateKey = {ka}\nAddress = {A}\n\
             [Peer]\nPublicKey = {pb}\nAllowedIPs = {B}/32\n{line}"
        );
        let b = format!(
            "[Interface]\nPrivateKey = {kb}\nAddress = {B}\n\
             [Peer]\nPublicKey = {pa}\nAllowedIPs = {A}/32\nEndpoint = 192.0.2.1:1\n{line}"
        );
        (Peers::new(&config::parse(&a).unwrap()).unwrap(), Peers::new(&config::parse(&b).unwrap()).unwrap())
    }

    /// What settle returns: the IP packets that came out of A and of B,
    /// and the type of each WireGuard message that crossed, in order.
    type Settled = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>);

    /// Carries datagrams between the two until neither has more to send.
    /// A is at port 1, and B at `b_port`.
    fn settle(a: &mut Peers, b: &mut Peers, to_a: &mut VecDeque<Vec<u8>>, b_port: u16) -> Settled {
        let (mut to_b, mut out_a, mut out_b, mut types) = (VecDeque::new(), Vec::new(), Vec::new(), Vec::new());
        while !to_a.is_empty() || !to_b.is_empty() {
            if let Some(d) = to_a.pop_front() {
                types.push(d[0]);
                out_a.extend(a.receive(&d, at(b_port), &mut |d, _| to_b.push_back(d.to_vec())));
            }
            if let Some(d) = to_b.pop_front() {
                types.push(d[0]);
                out_b.extend(b.receive(&d, at(1), &mut |d, _| to_a.push_back(d.to_vec())));
            }
        }
        (out_a, out_b, types)
    }

    /// Builds a small IPv4 packet from one address to another.
    fn ip(src: &str, dst: &str) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0, 0];
        for addr in [src, dst] {
            p.extend(addr.parse::<std::net::Ipv4Addr>().unwrap().octets());
        }
        p.extend(b"data");
        p
    }

    /// Returns the datagrams that sending an IP packet produces.
    fn sent(peers: &mut Peers, packet: &[u8]) -> VecDeque<Vec<u8>> {
        let mut out = VecDeque::new();
        peers.send(packet, &mut |d, _| out.push_back(d.to_vec()));
        out
    }

    #[test]
    fn a_packet_crosses_each_way() {
        let (mut a, mut b) = pair();
        // The first packet has to wait for a handshake, which it starts.
        let there = ip(B, A);
        let mut datagrams = sent(&mut b, &there);
        let (out_a, out_b, types) = settle(&mut a, &mut b, &mut datagrams, 2);
        assert_eq!((out_a, out_b), (vec![there], vec![]));
        // These are an initiation, its response, a keepalive that confirms
        // the session, and the packet.
        assert_eq!(types, [1, 2, 4, 4]);
        let back = ip(A, B);
        let mut datagrams = sent(&mut a, &back);
        assert_eq!(datagrams.len(), 1);
        assert_eq!(b.receive(&datagrams.pop_front().unwrap(), at(1), &mut |_, _| ()), Some(back));
    }

    #[test]
    fn a_packet_is_padded_to_sixteen_bytes_and_arrives_as_it_was() {
        let (mut a, mut b) = pair();
        b.mtu = 1380;
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 2);
        // A data message is 32 bytes longer than what it carries.
        let mut packet = ip(B, A);
        for (length, carried) in [(24, 32), (32, 32), (33, 48), (1376, 1376), (1377, 1380), (1380, 1380)] {
            packet.resize(length, 7);
            packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            let mut datagrams = sent(&mut b, &packet);
            assert_eq!(datagrams[0].len(), carried + 32, "a packet of {length} bytes");
            assert_eq!(a.receive(&datagrams.pop_front().unwrap(), at(2), &mut |_, _| ()), Some(packet.clone()));
        }
    }

    #[test]
    fn a_peer_is_where_it_last_spoke_from() {
        let (mut a, mut b) = pair();
        assert_eq!(a.list[0].endpoint, None);
        assert!(sent(&mut a, &ip(A, B)).is_empty(), "A cannot reach B until B speaks");
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 2);
        assert_eq!(a.list[0].endpoint, Some(at(2)));
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 7);
        assert_eq!(a.list[0].endpoint, Some(at(7)));
    }

    #[test]
    fn a_peer_with_a_keepalive_is_greeted_at_once() {
        let (mut a, mut b) = pair_with("PersistentKeepalive = 25");
        a.start(&mut |_, _| panic!("A does not know where B is"));
        let mut datagrams = VecDeque::new();
        b.start(&mut |d, to| {
            assert_eq!(to, at(1));
            datagrams.push_back(d.to_vec());
        });
        let (_, _, types) = settle(&mut a, &mut b, &mut datagrams, 2);
        assert_eq!(types, [1, 2, 4], "an initiation, its response, and a keepalive that confirms the session");
        // A now knows where B is, and has a session to send in.
        let back = ip(A, B);
        let mut datagrams = sent(&mut a, &back);
        assert_eq!(datagrams.len(), 1);
        assert_eq!(b.receive(&datagrams.pop_front().unwrap(), at(1), &mut |_, _| ()), Some(back));

        let (_, mut b) = pair();
        b.start(&mut |_, _| panic!("B has no keepalive"));
    }

    /// This test waits out the 90 seconds for which boringtun tries a
    /// handshake, so it runs only when asked for, as "rake slow" asks.
    #[test]
    #[ignore]
    fn a_peer_with_a_keepalive_is_tried_for_as_long_as_it_is_silent() {
        let (_, mut b) = pair_with("PersistentKeepalive = 25");
        let begun = std::time::Instant::now();
        let mut sent = Vec::new();
        b.start(&mut |_, _| sent.push(begun.elapsed().as_secs()));
        while begun.elapsed().as_secs() < 110 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            b.tick(&mut |d, _| {
                assert_eq!(d[0], 1, "nothing but an initiation is sent");
                sent.push(begun.elapsed().as_secs());
            });
        }
        assert!(sent.iter().filter(|at| **at > 95).count() >= 2, "initiations left at {sent:?}");
    }

    // A is closed and started again with the same key, after it sent the
    // last packet. The new A holds no session, and has no endpoint for B,
    // which it had only heard from. B still holds the session, and sends a
    // keepalive in it, as WireGuard does ten seconds after data that it
    // did not answer and at each PersistentKeepalive. This is the fault: A
    // drops the keepalive and sends nothing, and it cannot send first. A
    // peer begins a new handshake when data that it sent has had no answer
    // for 15 seconds, and a keepalive is not data. So wireguard-go and the
    // kernel's WireGuard wait until the session is two minutes old.
    #[test]
    fn a_tunnel_started_again_is_silent_to_the_session_that_its_peer_kept() {
        let (mut a, mut b) = pair();
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 2);
        let mut last = sent(&mut a, &ip(A, B));
        assert_eq!(b.receive(&last.pop_front().unwrap(), at(1), &mut |_, _| ()), Some(ip(A, B)));
        let (mut a, _) = pair();
        let mut buf = [0; 256];
        let TunnResult::WriteToNetwork(keepalive) = b.list[0].tunn.encapsulate(&[], &mut buf) else {
            panic!("B sends in the session that it holds");
        };
        let mut answers = Vec::new();
        assert_eq!(a.receive(keepalive, at(2), &mut |d, to| answers.push((d[0], to))), None);
        assert_eq!(answers, []);
        assert_eq!(a.dropped, Dropped { unknown: 0, refused: 1, disallowed: 0, foreign: 0 });
        assert!(sent(&mut a, &ip(A, B)).is_empty(), "A cannot reach B");
    }

    #[test]
    fn a_handshake_with_a_bad_mac_is_dropped() {
        let (mut a, mut b) = pair();
        let mut datagrams = sent(&mut b, &ip(B, A));
        let good = datagrams.pop_front().unwrap();
        // The first MAC is the 16 bytes before the last 16.
        let mut bad = good.clone();
        bad[good.len() - 32] ^= 1;
        assert_eq!(a.receive(&bad, at(2), &mut |_, _| panic!("a bad MAC gets no answer")), None);
        assert_eq!(a.dropped, Dropped { unknown: 1, refused: 0, disallowed: 0, foreign: 0 });
        let mut answers = 0;
        a.receive(&good, at(2), &mut |_, _| answers += 1);
        assert_eq!(answers, 1);
    }

    #[test]
    fn a_flood_of_handshakes_is_asked_for_cookies() {
        let (mut a, _) = pair();
        // A session of B makes the initiations, each newer than the last.
        let theirs = PublicKey::from(keys::public(&[1; 32]));
        let mut b = Tunn::new(StaticSecret::from([2; 32]), theirs, None, None, 0, None);
        let mut buf = [0; 256];
        let mut answer = |a: &mut Peers, b: &mut Tunn| {
            let TunnResult::WriteToNetwork(initiation) = b.format_handshake_initiation(&mut buf, true) else {
                panic!("no initiation");
            };
            let mut answer = Vec::new();
            a.receive(initiation, at(2), &mut |d, _| answer = d.to_vec());
            answer
        };
        for _ in 0..HANDSHAKES_PER_SECOND {
            assert_eq!(answer(&mut a, &mut b)[0], 2, "a response");
        }
        let reply = answer(&mut a, &mut b);
        assert_eq!(reply[0], COOKIE_REPLY);
        // B takes the cookie, and its next initiation carries the MAC
        // that the cookie makes.
        assert!(matches!(b.decapsulate(None, &reply, &mut [0; 256]), TunnResult::Done));
        assert_eq!(answer(&mut a, &mut b)[0], 2);
        // A second later A counts afresh.
        std::thread::sleep(std::time::Duration::from_millis(1001));
        a.tick(&mut |_, _| ());
        let mut fresh = Tunn::new(StaticSecret::from([2; 32]), theirs, None, None, 0, None);
        assert_eq!(answer(&mut a, &mut fresh)[0], 2);
    }

    #[test]
    fn a_peer_that_completes_no_handshake_has_no_session() {
        // B has another preshared key than A has for it. So B can make
        // nothing of what A answers, and begins again.
        let (mut a, _) = pair_with(&format!("PresharedKey = {}\n", key(7).0));
        let theirs = PublicKey::from(keys::public(&[1; 32]));
        let mut b = Tunn::new(StaticSecret::from([2; 32]), theirs, Some([8; 32]), None, 0, None);
        let mut buf = [0; 256];
        // boringtun keeps the sessions of the last eight handshakes, and
        // the ninth takes the place of the first.
        for _ in 0..8 {
            let TunnResult::WriteToNetwork(initiation) = b.format_handshake_initiation(&mut buf, true) else {
                panic!("no initiation");
            };
            let mut answers = Vec::new();
            a.receive(initiation, at(2), &mut |d, _| answers.push(d[0]));
            assert_eq!(answers, [2], "A answers the initiation");
        }
        let mut text = String::new();
        a.stats(&mut text);
        assert_eq!(text.split(' ').nth(2), Some("-1"), "A has had no handshake with B");
        // A packet for B waits for a session, and A begins a handshake for
        // it. It does not leave in a session that B does not have.
        let types: Vec<u8> = sent(&mut a, &ip(A, B)).iter().map(|d| d[0]).collect();
        assert_eq!(types, [1]);
    }

    #[test]
    fn a_source_is_held_to_a_rate() {
        let mut sources = Sources::default();
        let (start, one, other) = (Instant::now(), "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let burst = (0..10).filter(|_| sources.allows(one, start)).count();
        assert_eq!(burst, SOURCE_BURST as usize);
        assert!(sources.allows(other, start), "each source has a count of its own");
        // A source earns a message in the twentieth part of a second.
        let later = start + Sources::COST;
        assert!(sources.allows(one, later) && !sources.allows(one, later));
        // The other source has saved up all that it may by now, and is
        // forgotten. The first is forgotten when it has.
        let rested = later + Duration::from_secs(60);
        sources.forget(later);
        assert_eq!(sources.0.keys().collect::<Vec<_>>(), [&one]);
        sources.forget(rested);
        assert!(sources.0.is_empty());
        assert_eq!((0..10).filter(|_| sources.allows(one, rested)).count(), SOURCE_BURST as usize);
        // The addresses of one /64 are one source.
        let mut sources = Sources::default();
        let hosts = (0..10).map(|n| format!("2001:db8::{n}").parse().unwrap());
        assert_eq!(hosts.filter(|host| sources.allows(*host, start)).count(), SOURCE_BURST as usize);
        assert!(sources.allows("2001:db8:0:1::1".parse().unwrap(), start));
        // When as many sources are counted as may be, another is not heard.
        let mut sources = Sources::default();
        for n in 0..SOURCES as u32 {
            assert!(sources.allows(IpAddr::V4(n.into()), start));
        }
        assert!(!sources.allows(one, start) && sources.allows(IpAddr::V4(7.into()), start));
    }

    #[test]
    fn a_source_with_a_cookie_is_held_to_a_rate_under_load() {
        let (mut a, _) = pair();
        let theirs = PublicKey::from(keys::public(&[1; 32]));
        let mut b = Tunn::new(StaticSecret::from([2; 32]), theirs, None, None, 0, None);
        let mut buf = [0; 256];
        let mut answer = |a: &mut Peers, b: &mut Tunn| {
            let TunnResult::WriteToNetwork(initiation) = b.format_handshake_initiation(&mut buf, true) else {
                panic!("no initiation");
            };
            let mut answer = Vec::new();
            a.receive(initiation, at(2), &mut |d, _| answer = d.to_vec());
            answer
        };
        // Until the tunnel is under load, a source is not counted.
        for _ in 0..HANDSHAKES_PER_SECOND {
            assert_eq!(answer(&mut a, &mut b)[0], 2, "a response");
        }
        let reply = answer(&mut a, &mut b);
        assert_eq!(reply[0], COOKIE_REPLY);
        assert!(matches!(b.decapsulate(None, &reply, &mut [0; 256]), TunnResult::Done));
        // With its cookie, the source is answered a burst, and then as
        // often as it earns a message. The 50 take a moment to make.
        let began = Instant::now();
        let answered = (0..50).filter(|_| answer(&mut a, &mut b).first() == Some(&2)).count();
        let earned = (began.elapsed().as_millis() / Sources::COST.as_millis()) as usize + 1;
        assert!((SOURCE_BURST as usize..=SOURCE_BURST as usize + earned).contains(&answered), "{answered} answered");
        assert!(answered < 50);
        // The tunnel counts the message that it answered with a cookie
        // as one from no peer.
        assert_eq!(a.dropped, Dropped { unknown: 1, refused: 50 - answered as u64, disallowed: 0, foreign: 0 });
    }

    #[test]
    fn a_peer_is_described_in_a_line() {
        let (mut a, mut b) = pair();
        let described = |peers: &Peers| {
            let mut text = String::new();
            peers.stats(&mut text);
            text
        };
        assert_eq!(described(&a), format!("{} - -1 0 0\n", key(2).1));
        assert_eq!(described(&b), format!("{} 192.0.2.1:1 -1 0 0\n", key(1).1));
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 2);
        let text = described(&a);
        let fields: Vec<&str> = text.split(' ').collect();
        assert_eq!(fields[..2], [key(2).1.as_str(), "192.0.2.1:2"]);
        assert!(fields[2].parse::<u32>().unwrap() < 60_000, "the handshake was a moment ago");
        assert_eq!(fields[3..], ["0", "24\n"], "A received the 24 bytes of the packet");
    }

    #[test]
    fn a_packet_held_for_a_session_goes_when_the_peer_begins_one() {
        let (mut a, mut b) = pair();
        a.list[0].endpoint = Some(at(2));
        let held = ip(A, B);
        assert_eq!(sent(&mut a, &held).len(), 1, "A begins a handshake, which is lost");
        let there = ip(B, A);
        let mut datagrams = sent(&mut b, &there);
        let (out_a, out_b, types) = settle(&mut a, &mut b, &mut datagrams, 2);
        assert_eq!((out_a, out_b), (vec![there], vec![held]));
        assert_eq!(types.iter().filter(|t| **t == 1).count(), 1, "B's handshake served both");
    }

    #[test]
    fn a_source_outside_allowed_ips_is_dropped() {
        let (mut a, mut b) = pair();
        let mut datagrams = sent(&mut b, &ip("10.9.0.3", A));
        let (out_a, _, types) = settle(&mut a, &mut b, &mut datagrams, 2);
        assert!(out_a.is_empty());
        assert_eq!(types, [1, 2, 4, 4], "the session is good, and only the packet is refused");
        assert_eq!(a.dropped, Dropped { unknown: 0, refused: 0, disallowed: 1, foreign: 0 });
        // The same peer is heard when it sends from its own address.
        let mut datagrams = sent(&mut b, &ip(B, A));
        assert_eq!(settle(&mut a, &mut b, &mut datagrams, 2).0, [ip(B, A)]);
    }

    /// Builds the peers of a tunnel at 10.9.0.1 that has two peers, and
    /// the peers of each of those two. The first peer is at port 2 and
    /// the second at port 3.
    fn three(first: &str, second: &str) -> (Peers, Peers, Peers) {
        let ((ka, pa), (kb, pb), (kc, pc)) = (key(1), key(2), key(3));
        let a = format!(
            "[Interface]\nPrivateKey = {ka}\nAddress = {A}\n\
             [Peer]\nPublicKey = {pb}\nAllowedIPs = {first}\n\
             [Peer]\nPublicKey = {pc}\nAllowedIPs = {second}"
        );
        let other = |key: &str| {
            let conf = format!(
                "[Interface]\nPrivateKey = {key}\nAddress = {B}\n\
                 [Peer]\nPublicKey = {pa}\nAllowedIPs = {A}/32\nEndpoint = 192.0.2.1:1"
            );
            Peers::new(&config::parse(&conf).unwrap()).unwrap()
        };
        (Peers::new(&config::parse(&a).unwrap()).unwrap(), other(&kb), other(&kc))
    }

    #[test]
    fn a_peer_does_not_send_as_an_address_that_another_peer_holds_more_closely() {
        let (mut a, mut wide, mut narrow) = three("10.9.0.0/24", "10.9.0.2/32");
        // 10.9.0.2 is in the first peer's net, and a packet to it goes to
        // the second peer.
        let mut datagrams = sent(&mut wide, &ip("10.9.0.2", A));
        assert!(settle(&mut a, &mut wide, &mut datagrams, 2).0.is_empty());
        assert_eq!(a.dropped, Dropped { unknown: 0, refused: 0, disallowed: 1, foreign: 0 });
        let mut datagrams = sent(&mut wide, &ip("10.9.0.3", A));
        assert_eq!(settle(&mut a, &mut wide, &mut datagrams, 2).0, [ip("10.9.0.3", A)]);
        let mut datagrams = sent(&mut narrow, &ip("10.9.0.2", A));
        assert_eq!(settle(&mut a, &mut narrow, &mut datagrams, 3).0, [ip("10.9.0.2", A)]);
        // The second peer has that one address and no other.
        let mut datagrams = sent(&mut narrow, &ip("10.9.0.3", A));
        assert!(settle(&mut a, &mut narrow, &mut datagrams, 3).0.is_empty());
        assert_eq!(a.dropped.disallowed, 2);
    }

    #[test]
    fn a_net_that_two_peers_have_is_the_later_one_s() {
        let (mut a, mut first, mut second) = three("10.9.0.2/32", "10.9.0.2/32");
        let mut datagrams = sent(&mut first, &ip(B, A));
        assert!(settle(&mut a, &mut first, &mut datagrams, 2).0.is_empty());
        let mut datagrams = sent(&mut second, &ip(B, A));
        assert_eq!(settle(&mut a, &mut second, &mut datagrams, 3).0, [ip(B, A)]);
        assert_eq!(a.route(&B.parse().unwrap()), Some(1));
    }

    /// Builds a small IPv6 packet from one address to another.
    fn ip6(src: &str, dst: &str) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 4, 253, 64];
        for addr in [src, dst] {
            p.extend(addr.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        p.extend(b"data");
        p
    }

    #[test]
    fn a_source_that_no_peer_can_have_is_dropped() {
        // B is a gateway to A: every address is in its AllowedIPs.
        let ((ka, pa), (kb, pb)) = (key(1), key(2));
        let a = format!(
            "[Interface]\nPrivateKey = {ka}\nAddress = {A}, fd09::1\n\
             [Peer]\nPublicKey = {pb}\nAllowedIPs = 0.0.0.0/0, ::/0"
        );
        let b = format!(
            "[Interface]\nPrivateKey = {kb}\nAddress = {B}\n\
             [Peer]\nPublicKey = {pa}\nAllowedIPs = {A}/32, fd09::1/128\nEndpoint = 192.0.2.1:1"
        );
        let mut a = Peers::new(&config::parse(&a).unwrap()).unwrap();
        let mut b = Peers::new(&config::parse(&b).unwrap()).unwrap();
        let mut refused = 0;
        // The loopback address, an address of A, and addresses that are
        // the source of no packet.
        for src in ["127.0.0.1", "127.9.9.9", A, "224.0.0.1", "255.255.255.255", "0.0.0.0"] {
            let mut datagrams = sent(&mut b, &ip(src, A));
            assert!(settle(&mut a, &mut b, &mut datagrams, 2).0.is_empty(), "{src}");
            refused += 1;
            assert_eq!(a.dropped, Dropped { unknown: 0, refused: 0, disallowed: refused, foreign: 0 }, "{src}");
        }
        // And an IPv4 address in the dress of an IPv6 address, which
        // Ruby would take for the address of another peer.
        for src in ["::1", "fd09::1", "ff02::1", "::", "::ffff:10.9.0.2", "::ffff:127.0.0.1"] {
            let mut datagrams = sent(&mut b, &ip6(src, "fd09::1"));
            assert!(settle(&mut a, &mut b, &mut datagrams, 2).0.is_empty(), "{src}");
            refused += 1;
            assert_eq!(a.dropped.disallowed, refused, "{src}");
        }
        for packet in [ip(B, A), ip("192.0.2.7", A), ip6("fd09::2", "fd09::1"), ip6("2001:db8::7", "fd09::1")] {
            let mut datagrams = sent(&mut b, &packet);
            assert_eq!(settle(&mut a, &mut b, &mut datagrams, 2).0, [packet]);
        }
    }

    /// Returns the Internet checksum of some bytes.
    fn checksum(bytes: &[u8]) -> u16 {
        let word = |pair: &[u8]| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        let mut sum: u32 = bytes.chunks(2).map(word).sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Builds a TCP SYN from one address to port 7 of another, in IPv4 or
    /// in IPv6 as the addresses are.
    fn syn(src: &str, dst: &str) -> Vec<u8> {
        // The segment has two ports and a sequence number, and no ACK. Its
        // header is five words long, and has the flag SYN and a window.
        let mut tcp = vec![0xc7, 0x38, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0];
        // TCP sums the addresses, the length of the segment and its
        // protocol number before the segment.
        let (mut packet, before) = match (src.parse().unwrap(), dst.parse().unwrap()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut header =
                    [&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0][..], &src.octets(), &dst.octets()].concat();
                let sum = checksum(&header);
                header[10..12].copy_from_slice(&sum.to_be_bytes());
                (header, [&src.octets()[..], &dst.octets(), &[0, 6, 0, 20]].concat())
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let header = [&[0x60, 0, 0, 0, 0, 20, 6, 64][..], &src.octets(), &dst.octets()].concat();
                (header, [&src.octets()[..], &dst.octets(), &[0, 0, 0, 20, 0, 0, 0, 6]].concat())
            }
            _ => panic!("{src} and {dst} are of two families"),
        };
        let sum = checksum(&[before, tcp.clone()].concat());
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        packet.extend(tcp);
        packet
    }

    /// Builds an IPv6 packet whose hop-by-hop header has an option that
    /// no host knows. The option is of type 0x80, and RFC 8200 has a host
    /// answer it with an ICMPv6 Parameter Problem, whatever its
    /// destination. No header follows.
    fn unknown_option(src: &str, dst: &str) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 8, 0, 64];
        for addr in [src, dst] {
            p.extend(addr.parse::<Ipv6Addr>().unwrap().octets());
        }
        p.extend([59, 0, 0x80, 4, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn a_packet_for_an_address_that_the_tunnel_does_not_have_is_dropped() {
        // Each of A and B is a gateway to the other: every address is in
        // the AllowedIPs of each.
        let ((ka, pa), (kb, pb)) = (key(1), key(2));
        let cfg = config::parse(&format!(
            "[Interface]\nPrivateKey = {ka}\nAddress = {A}, fd09::1\n\
             [Peer]\nPublicKey = {pb}\nAllowedIPs = 0.0.0.0/0, ::/0"
        ))
        .unwrap();
        let b = format!(
            "[Interface]\nPrivateKey = {kb}\nAddress = {B}, fd09::2\n\
             [Peer]\nPublicKey = {pa}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:1"
        );
        let (mut a, mut b) = (Peers::new(&cfg).unwrap(), Peers::new(&config::parse(&b).unwrap()).unwrap());
        let mut stack = crate::tcp::Stack::new(&cfg, false, crate::sys::epoll().unwrap());
        // B sends a packet. A gives its stack what it takes, and the stack
        // answers. Each answer is a reset, a Parameter Problem or another
        // packet, from an address.
        let mut answers = |packet: &[u8]| {
            let mut datagrams = sent(&mut b, packet);
            settle(&mut a, &mut b, &mut datagrams, 2).0.into_iter().for_each(|taken| stack.receive(taken));
            stack.turn();
            let answers = std::iter::from_fn(|| stack.transmit()).map(|answer| {
                let kind = if crate::packet::rst(&answer) {
                    "a reset"
                } else if answer[0] >> 4 == 6 && answer[6] == 58 && answer[40] == 4 {
                    "a Parameter Problem"
                } else {
                    "another packet"
                };
                let from = match answer[0] >> 4 {
                    4 => IpAddr::from(<[u8; 4]>::try_from(&answer[12..16]).unwrap()),
                    _ => IpAddr::from(<[u8; 16]>::try_from(&answer[8..24]).unwrap()),
                };
                (kind, from)
            });
            answers.collect::<Vec<_>>()
        };
        // Nothing listens on port 7 of A, so a SYN to it is reset. Each
        // answer comes from the address that the packet was sent to.
        let to = |packet: &[u8]| Tunn::dst_address(packet).unwrap();
        for (packet, kind) in [(syn(B, A), "a reset"), (unknown_option("fd09::2", "fd09::1"), "a Parameter Problem")] {
            assert_eq!(answers(&packet), [(kind, to(&packet))]);
        }
        // smoltcp would answer a SYN to a broadcast or a multicast address
        // in the same way, and one to the loopback address of IPv6. It
        // would answer an option that it does not know whatever the
        // address. Each answer would come from an address that A does not
        // have. RFC 1122 has a TCP drop a SYN to a broadcast or a multicast
        // address (section 4.2.3.10), and RFC 4443 has an ICMPv6 error
        // come from an address of the host (section 2.2). A drops each
        // packet before its stack sees it.
        for packet in [
            syn(B, "255.255.255.255"),
            syn(B, "224.0.0.1"),
            syn("fd09::2", "ff02::1"),
            syn("fd09::2", "::1"),
            unknown_option("fd09::2", "2001:db8::1"),
        ] {
            assert_eq!(answers(&packet), [], "{}", to(&packet));
        }
        assert_eq!(a.dropped, Dropped { foreign: 5, ..Dropped::default() });
    }

    #[test]
    fn what_no_peer_sent_is_dropped() {
        let (mut a, mut b) = pair();
        let mut datagrams = sent(&mut b, &ip(B, A));
        settle(&mut a, &mut b, &mut datagrams, 2);
        let mut replies = 0;
        assert_eq!(a.receive(b"not WireGuard", at(9), &mut |_, _| replies += 1), None);
        // This data packet names a session index that no peer of A holds.
        let mut stray = sent(&mut b, &ip(B, A)).pop_front().unwrap();
        stray[5] ^= 0xff;
        assert_eq!(a.receive(&stray, at(9), &mut |_, _| replies += 1), None);
        // This one names the right session, and its payload is damaged.
        let mut damaged = sent(&mut b, &ip(B, A)).pop_front().unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(a.receive(&damaged, at(9), &mut |_, _| replies += 1), None);
        assert_eq!((&a.dropped, replies), (&Dropped { unknown: 2, refused: 1, disallowed: 0, foreign: 0 }, 0));
        assert_eq!(a.list[0].endpoint, Some(at(2)), "none of the three moved the endpoint");
    }

    #[test]
    fn a_packet_goes_to_the_longest_prefix_or_nowhere() {
        let ((ours, _), (_, first), (_, second)) = (key(1), key(2), key(3));
        let conf = format!(
            "[Interface]\nPrivateKey = {ours}\nAddress = 10.9.0.1\n\
             [Peer]\nPublicKey = {first}\nAllowedIPs = 10.0.0.0/8, fd00::/8\n\
             [Peer]\nPublicKey = {second}\nAllowedIPs = 10.9.0.0/24"
        );
        let peers = Peers::new(&config::parse(&conf).unwrap()).unwrap();
        let route = |addr: &str| peers.route(&addr.parse().unwrap());
        assert_eq!(route("10.9.0.7"), Some(1));
        assert_eq!(route("10.9.1.7"), Some(0));
        assert_eq!(route("fd00::1"), Some(0));
        assert_eq!(route("192.0.2.1"), None);
        assert!(peers.reaches(&"10.1.1.1".parse().unwrap()));
        assert!(!peers.reaches(&"11.1.1.1".parse().unwrap()));
    }

    #[test]
    fn a_peer_may_not_have_a_key_that_makes_no_secret() {
        // Two of the points of low order on the curve, as a key gives
        // them.
        let mut one = [0; 32];
        one[0] = 1;
        for low in [[0; 32], one] {
            let conf = format!(
                "[Interface]\nPrivateKey = {}\nAddress = 10.9.0.1\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.9.0.2/32",
                key(1).0,
                keys::encode(&low)
            );
            assert_eq!(
                Peers::new(&config::parse(&conf).unwrap()).err().unwrap(),
                "a peer has a PublicKey that makes no secret"
            );
        }
    }

    #[test]
    fn two_peers_may_not_share_a_key() {
        let ((ours, _), (_, peer)) = (key(1), key(2));
        let conf = format!(
            "[Interface]\nPrivateKey = {ours}\nAddress = 10.9.0.1\n\
             [Peer]\nPublicKey = {peer}\nAllowedIPs = 10.9.0.2/32\n\
             [Peer]\nPublicKey = {peer}\nAllowedIPs = 10.9.0.3/32"
        );
        assert_eq!(Peers::new(&config::parse(&conf).unwrap()).err().unwrap(), "two peers have the same PublicKey");
    }
}
