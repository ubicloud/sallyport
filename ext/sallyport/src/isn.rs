//! The sequence number that a connection from the tunnel begins at.
//!
//! A peer that ended a connection first may still hold it in TIME-WAIT
//! when a new connection from the tunnel has the same addresses and
//! ports. The peer takes the new SYN only if its number is beyond what
//! the old connection sent. So the number is that of a clock, which
//! goes on faster than a connection sends, plus a keyed hash of the
//! addresses and ports, as Linux numbers its own connections
//! (secure_tcp_seq_and_ts_off in net/core/secure_seq.c). The clock is
//! CLOCK_REALTIME in ticks of 64 ns, so it goes round in about 275 s.
//!
//! The key is derived from the tunnel's private key, so a tunnel that
//! is made again with that key numbers its connections as the old one
//! did. It is never written out: neither its Debug nor an error shows
//! it.

use crate::keys;
use smoltcp::wire::{IpEndpoint, TcpSeqNumber};
use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

/// The label of the key, which no other use of the private key has.
const LABEL: &[u8] = b"sallyport tcp isn key v1";

// TLA-isn@0> EXTENDS Integers
// TLA-isn@0> CONSTANTS N,        \* the numbers that a sequence number can have, 2^32 in TCP
// TLA-isn@0>           TW,       \* how long the peer holds a TIME-WAIT, in ticks of the clock
// TLA-isn@0>           MaxTime,  \* how long the model runs, in ticks
// TLA-isn@0>           MaxSent,  \* the octets that a connection sends at the most
// TLA-isn@0>           Keys,     \* the key that each private key gives, as a record
// TLA-isn@0>           Peer,     \* "linux", "linux-rfc1337", "freebsd" or "vpp"
// TLA-isn@0>           Fault     \* the fault that a variant puts in, or "none"
// TLA-isn@0> \* Linux holds a TIME-WAIT for 60 s (TCP_TIMEWAIT_LEN in include/net/tcp.h),
// TLA-isn@0> \* and half of the clock's round is about 137 s.
// TLA-isn@0> ASSUME TW < N \div 2
// TLA-isn@0> Privs == DOMAIN Keys
// TLA-isn@0> VARIABLES t,      \* the time, in ticks of the clock
// TLA-isn@0>           clock,  \* the tunnel's clock, which is the time unless it steps back
// TLA-isn@0>           priv,   \* the private key that the tunnel has
// TLA-isn@0>           key,    \* the key that the tunnel numbers its connections with
// TLA-isn@0>           life,   \* our end of the connection that is open, if one is
// TLA-isn@0>           tw,     \* the TIME-WAIT that the peer holds of the connection before
// TLA-isn@0>           met     \* what came of the last SYN that met a TIME-WAIT, if one has
// TLA-isn@0> vars == <<t, clock, priv, key, life, tw, met>>
// TLA-isn@0> None == [state |-> "none"]
// TLA-isn@0> Gone == [held |-> FALSE]
// TLA-isn@0> \* What a step leaves as it was. A step forgets the last SYN unless it is one.
// TLA-isn@0> Quiet(others) == UNCHANGED others /\ met' = {}
// TLA-isn@0> Mod(x) == x % N
// TLA-isn@0> \* How far the number a is beyond b, going round.
// TLA-isn@0> Beyond(a, b) == Mod(a - b)
// TLA-isn@0> \* isn::at. The model has the hash of the addresses and ports as the key
// TLA-isn@0> \* itself, since it has one connection's addresses and ports.
// TLA-isn@0> Isn(k, c) == Mod(k + c)
// TLA-isn@0> Init == /\ t = 0
// TLA-isn@0>         /\ clock = 0
// TLA-isn@0>         /\ priv \in Privs
// TLA-isn@0>         /\ key = Keys[priv]
// TLA-isn@0>         /\ life = None
// TLA-isn@0>         /\ tw = Gone
// TLA-isn@0>         /\ met = {}

/// A tunnel hashes the addresses and ports of a connection with this key.
#[derive(Clone, Copy, PartialEq)]
pub struct Key([u8; 16]);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("isn::Key(..)")
    }
}

impl Key {
    // TLA-isn> \* Stack::new. A tunnel is made again with the same private key, and has
    // TLA-isn> \* the same key. A connection that it has then is cut, which the model
    // TLA-isn> \* leaves out.
    // TLA-isn> Restart == /\ life.state = "none"
    // TLA-isn>            /\ key' \in IF Fault = "random key" THEN 0..(N - 1) ELSE {Keys[priv]}
    // TLA-isn>            /\ Quiet(<<t, clock, priv, life, tw>>)
    // TLA-isn> \* The tunnel is given a new private key, which gives another key.
    // TLA-isn> Rekey == /\ life.state = "none"
    // TLA-isn>          /\ \E p \in Privs \ {priv} : priv' = p /\ key' = Keys[p]
    // TLA-isn>          /\ Quiet(<<t, clock, life, tw>>)
    /// Derives the key from the tunnel's private key, by BLAKE2s keyed
    /// with the private key, of a label of its own.
    pub fn derive(private: &keys::Key) -> Key {
        use blake2::digest::{KeyInit, Mac};
        let mut mac =
            <blake2::Blake2sMac256 as KeyInit>::new_from_slice(private).expect("BLAKE2s takes a key of 32 bytes");
        mac.update(LABEL);
        let out = mac.finalize().into_bytes();
        Key(out[..16].try_into().expect("BLAKE2s gives 32 bytes"))
    }
}

/// Returns CLOCK_REALTIME in nanoseconds since the epoch.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

// TLA-isn> \* The time goes on, and a TIME-WAIT may end.
// TLA-isn> Tick == /\ t < MaxTime
// TLA-isn>         /\ t' = t + 1
// TLA-isn>         /\ clock' = clock + 1
// TLA-isn>         /\ tw' = IF tw.held /\ t' >= tw.until THEN Gone ELSE tw
// TLA-isn>         /\ Quiet(<<priv, key, life>>)
// TLA-isn> \* A clock of real time can be set back, as NTP may set it.
// TLA-isn> StepBack == /\ Fault = "clock steps back"
// TLA-isn>             /\ clock > 0
// TLA-isn>             /\ clock' \in 0..(clock - 1)
// TLA-isn>             /\ Quiet(<<t, priv, key, life, tw>>)
/// Returns the number that a connection between two ends begins at, at
/// a time of CLOCK_REALTIME in nanoseconds. As Linux has it, the hash is
/// SipHash-2-4, and the clock is the time in ticks of 64 ns.
#[allow(deprecated)] // std's SipHasher is SipHash-2-4, which the hash is to stay.
pub fn at(key: &Key, local: SocketAddr, remote: SocketAddr, ns: u64) -> u32 {
    use std::hash::{Hasher, SipHasher};
    let half = |at: usize| u64::from_le_bytes(key.0[at..at + 8].try_into().expect("8 bytes"));
    let mut h = SipHasher::new_with_keys(half(0), half(8));
    for addr in [local.ip(), remote.ip()] {
        match addr {
            IpAddr::V4(a) => h.write(&a.octets()),
            IpAddr::V6(a) => h.write(&a.octets()),
        }
    }
    h.write(&local.port().to_be_bytes());
    h.write(&remote.port().to_be_bytes());
    (h.finish() as u32).wrapping_add((ns >> 6) as u32)
}

std::thread_local! {
    /// The key of the stack that is making a connection on this thread.
    static LENT: Cell<Option<Key>> = const { Cell::new(None) };
}

/// Has `generate` number the connections that `f` begins with a key.
/// smoltcp's socket calls it as it connects, and gives it no more than
/// the two ends.
pub fn lend<R>(key: &Key, f: impl FnOnce() -> R) -> R {
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            LENT.with(|k| k.set(None));
        }
    }
    LENT.with(|k| k.set(Some(*key)));
    let _back = Back;
    f()
}

// TLA-isn> \* Stack::connect. A connection takes a port at random, and so it may have
// TLA-isn> \* the addresses and ports of the connection before it at any time.
// TLA-isn> Connect == /\ life.state = "none"
// TLA-isn>            /\ \E isn \in IF Fault = "random isn" THEN 0..(N - 1) ELSE {Isn(key, clock)} :
// TLA-isn>                 life' = [state |-> "syn", isn |-> isn, born |-> t, sent |-> 0, priv |-> priv]
// TLA-isn>            /\ Quiet(<<t, clock, priv, key, tw>>)
/// smoltcp's generator of the numbers of a socket, which Sock::connecting
/// gives it. It is called inside `lend`.
pub fn generate(local: IpEndpoint, remote: IpEndpoint) -> TcpSeqNumber {
    let key = LENT.with(Cell::get).expect("a socket connects inside isn::lend");
    TcpSeqNumber(at(&key, local.into(), remote.into(), now()) as i32)
}

// TLA-isn> \* What a stack does with a SYN numbered x that meets a TIME-WAIT in which
// TLA-isn> \* the next number is r. Linux takes the SYN if after(x, r), which
// TLA-isn> \* include/net/tcp.h has as (__s32)(r - x) < 0
// TLA-isn> \* (tcp_timewait_state_process in net/ipv4/tcp_minisocks.c). FreeBSD takes it
// TLA-isn> \* if SEQ_GT(x, r), which is (int)(x - r) > 0 (tcp_twcheck in
// TLA-isn> \* sys/netinet/tcp_timewait.c). VPP takes it if seq_geq(x, r), which is
// TLA-isn> \* (i32)(x - r) >= 0 (syn_during_timewait in src/vnet/tcp/tcp_input.c). Each
// TLA-isn> \* also takes a SYN whose timestamp is newer, and the tunnel sends none.
// TLA-isn> Takes(x, r) == CASE Peer \in {"linux", "linux-rfc1337"} -> Beyond(x, r) \in 1..(N \div 2)
// TLA-isn>                  [] Peer = "freebsd" -> Beyond(x, r) \in 1..(N \div 2 - 1)
// TLA-isn>                  [] Peer = "vpp" -> Beyond(x, r) \in 0..(N \div 2 - 1)
// TLA-isn> \* Linux answers a SYN that it does not take with an ACK of r, unless
// TLA-isn> \* tcp_timewait_check_oow_rate_limit holds the ACK back. FreeBSD drops a
// TLA-isn> \* SYN that it does not take, as a segment without an ACK, and VPP drops it.
// TLA-isn> Acks == IF Peer \in {"linux", "linux-rfc1337"} THEN {TRUE, FALSE} ELSE {FALSE}
// TLA-isn> \* smoltcp in SYN-SENT passes over an ACK of x + 1, and answers an ACK of any
// TLA-isn> \* other number with a reset numbered as the ACK's number, r. Linux's
// TLA-isn> \* TIME-WAIT takes a reset numbered r, and ends unless tcp_rfc1337 is set.
// TLA-isn> Kills(x, r) == Peer = "linux" /\ Mod(x + 1) # r
// TLA-isn> \* The SYN reaches the peer. smoltcp sends it again, with the same number,
// TLA-isn> \* until it is answered.
// TLA-isn> Syn == /\ life.state = "syn"
// TLA-isn>        /\ IF ~tw.held
// TLA-isn>           THEN life' = [life EXCEPT !.state = "est"] /\ tw' = tw /\ met' = {}
// TLA-isn>           ELSE LET x == life.isn
// TLA-isn>                    taken == Takes(x, tw.rcv)
// TLA-isn>                IN \E acked \in Acks :
// TLA-isn>                     LET killed == ~taken /\ acked /\ Kills(x, tw.rcv)
// TLA-isn>                     IN /\ met' = {[peer |-> Peer, n |-> N, old |-> tw.priv, new |-> life.priv,
// TLA-isn>                                   born_old |-> tw.born, born_new |-> life.born, used |-> tw.used,
// TLA-isn>                                   isn_old |-> tw.isn, isn_new |-> x, rcv |-> tw.rcv,
// TLA-isn>                                   taken |-> taken, killed |-> killed]}
// TLA-isn>                        /\ life' = IF taken THEN [life EXCEPT !.state = "est"] ELSE life
// TLA-isn>                        /\ tw' = IF taken \/ killed THEN Gone ELSE tw
// TLA-isn>        /\ UNCHANGED <<t, clock, priv, key>>
// TLA-isn> \* Ruby gives the connection up while it waits.
// TLA-isn> GiveUp == /\ life.state = "syn"
// TLA-isn>           /\ life' = None
// TLA-isn>           /\ Quiet(<<t, clock, priv, key, tw>>)
// TLA-isn> \* The connection sends an octet. It may send faster than the clock goes.
// TLA-isn> Send == /\ life.state = "est"
// TLA-isn>         /\ life.sent < MaxSent
// TLA-isn>         /\ life' = [life EXCEPT !.sent = @ + 1]
// TLA-isn>         /\ Quiet(<<t, clock, priv, key, tw>>)
// TLA-isn> \* The peer ends the connection first, and holds it in TIME-WAIT once our
// TLA-isn> \* FIN has come. It then waits for the number past the SYN, the octets
// TLA-isn> \* and the FIN.
// TLA-isn> Close == /\ life.state = "est"
// TLA-isn>          /\ tw' = [held |-> TRUE, until |-> t + TW, rcv |-> Mod(life.isn + life.sent + 2),
// TLA-isn>                    isn |-> life.isn, born |-> life.born, used |-> life.sent + 2, priv |-> life.priv]
// TLA-isn>          /\ life' = None
// TLA-isn>          /\ Quiet(<<t, clock, priv, key>>)
// TLA-isn@90> Next == Tick \/ StepBack \/ Connect \/ Syn \/ GiveUp \/ Send \/ Close \/ Restart \/ Rekey
// TLA-isn@90> Spec == Init /\ [][Next]_vars
// TLA-isn@90> \* The clock went on by more than the old connection used of the numbers,
// TLA-isn@90> \* and by less than half of its round.
// TLA-isn@90> InBudget(m) == LET d == (m.born_new - m.born_old) - m.used IN 0 < d /\ d < N \div 2
// TLA-isn@90> \* A SYN that meets a TIME-WAIT of a connection that had the same private
// TLA-isn@90> \* key is taken, if the clock had the budget for what the old one sent.
// TLA-isn@90> Taken == \A m \in met : m.old = m.new /\ InBudget(m) => m.taken
// TLA-isn@90> \* Our reset then ends no TIME-WAIT.
// TLA-isn@90> Unkilled == \A m \in met : m.old = m.new /\ InBudget(m) => ~m.killed
// TLA-isn@90> TypeOK == /\ t \in 0..MaxTime
// TLA-isn@90>           /\ priv \in Privs
// TLA-isn@90>           /\ key \in 0..(N - 1)
// TLA-isn@90>           /\ life.state \in {"none", "syn", "est"}
// TLA-isn@90>           /\ tw.held \in BOOLEAN
// TLA-isn@90> \* What `rake conform` holds the code to: each SYN that meets a TIME-WAIT.
// TLA-isn@90> Meets == met
//
// The model has a sequence space of 8 numbers, and a TIME-WAIT of 3
// ticks. A connection sends 4 octets at the most, and the model runs
// for 9 ticks, so that a connection can use more of the numbers than
// the clock goes on by, and a SYN can come more than half of a round
// after the connection before it began.
//
// TLA-isn.cfg> SPECIFICATION Spec
// TLA-isn.cfg> CONSTANTS N = 16
// TLA-isn.cfg>   TW = 5
// TLA-isn.cfg>   MaxTime = 13
// TLA-isn.cfg>   MaxSent = 6
// TLA-isn.cfg>   Keys = [p1 |-> 0, p2 |-> 5]
// TLA-isn.cfg>   Peer = "linux"
// TLA-isn.cfg>   Fault = "none"
// TLA-isn.cfg> INVARIANTS TypeOK Taken Unkilled
// TLA-isn.cfg> CHECK_DEADLOCK FALSE
//
// The model is checked with the other peers too: Linux with tcp_rfc1337
// set, FreeBSD and VPP.
//
// TLA-isn.cfg/rfc1337> Peer = "linux-rfc1337"
// TLA-isn.cfg/freebsd> Peer = "freebsd"
// TLA-isn.cfg/vpp> Peer = "vpp"
//
// Each of these variants has a fault that the code avoids, and the model
// finds each. A connection begins at a random number, as the connections of smoltcp do:
//
// TLA-isn.cfg/random-isn!Taken> Fault = "random isn"
//
// Its SYN is then not taken, and our reset ends the TIME-WAIT:
//
// TLA-isn.cfg/random-isn-kills!Unkilled> Fault = "random isn"
//
// A tunnel that is made again draws a key at random:
//
// TLA-isn.cfg/random-key!Taken> Fault = "random key"
//
// The clock steps back:
//
// TLA-isn.cfg/clock-back!Taken> Fault = "clock steps back"

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlc::fields;

    const ALICE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const BOB: &str = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=";

    fn ends(local: &str, remote: &str) -> (SocketAddr, SocketAddr) {
        (local.parse().unwrap(), remote.parse().unwrap())
    }

    fn key(private: &str) -> Key {
        Key::derive(&keys::decode(private).unwrap())
    }

    #[test]
    fn a_key_is_derived_from_the_private_key_alone_and_never_shown() {
        // A tunnel that is made again with a private key numbers its
        // connections as before, and does in a later version.
        assert_eq!(key(ALICE), key(ALICE));
        assert_ne!(key(ALICE), key(BOB));
        let (local, remote) = ends("10.9.0.1:49152", "10.9.0.2:22");
        assert_eq!(at(&key(ALICE), local, remote, 0), 0xfdd3_22a7);
        assert_eq!(format!("{:?}", key(ALICE)), "isn::Key(..)");
    }

    #[test]
    fn the_number_goes_on_with_the_clock_in_ticks_of_64_ns() {
        let k = key(ALICE);
        let (local, remote) = ends("10.9.0.1:49152", "10.9.0.2:22");
        let start = 1_796_000_000_000_000_000;
        let first = at(&k, local, remote, start);
        for later in [0, 63, 64, 1_000_000, 60_000_000_000, 137_000_000_000, 275_000_000_000] {
            let n = at(&k, local, remote, start + later);
            assert_eq!(n.wrapping_sub(first), ((start + later) >> 6).wrapping_sub(start >> 6) as u32);
        }
        // Within half of a round, a later number is after an earlier one,
        // as Linux's after() has it.
        let mut last = first;
        for step in 1..1000u64 {
            let n = at(&k, local, remote, start + step * 137_000_000);
            assert!((last.wrapping_sub(n) as i32) < 0, "{n} is after {last}");
            last = n;
        }
    }

    #[test]
    fn each_pair_of_ends_has_numbers_of_its_own() {
        let k = key(ALICE);
        let pairs = [
            ends("10.9.0.1:49152", "10.9.0.2:22"),
            ends("10.9.0.1:49153", "10.9.0.2:22"),
            ends("10.9.0.1:49152", "10.9.0.2:23"),
            ends("10.9.0.1:49152", "10.9.0.3:22"),
            ends("10.9.0.4:49152", "10.9.0.2:22"),
            ends("[fd07::1]:49152", "[fd07::2]:22"),
        ];
        let numbers: std::collections::HashSet<u32> = pairs.iter().map(|&(l, r)| at(&k, l, r, 0)).collect();
        assert_eq!(numbers.len(), pairs.len());
    }

    #[test]
    fn a_socket_connects_with_the_number_of_the_key_that_is_lent() {
        let k = key(ALICE);
        let (local, remote) = ends("10.9.0.1:49152", "10.9.0.2:22");
        let before = now();
        let n = lend(&k, || generate(local.into(), remote.into())).0 as u32;
        let after = now();
        assert!(n.wrapping_sub(at(&k, local, remote, before)) <= ((after >> 6) - (before >> 6)) as u32);
        assert_eq!(LENT.with(Cell::get), None);
    }

    /// The peers' rules, as their C has them, on numbers of 32 bits.
    fn takes(peer: &str, x: u32, r: u32) -> bool {
        match peer {
            "linux" | "linux-rfc1337" => (r.wrapping_sub(x) as i32) < 0,
            "freebsd" => (x.wrapping_sub(r) as i32) > 0,
            "vpp" => (x.wrapping_sub(r) as i32) >= 0,
            _ => panic!("no peer {peer}"),
        }
    }

    #[test]
    fn the_numbers_are_those_of_the_model_isn() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_ISN_MEETS") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let (local, remote) = ends("10.9.0.1:49152", "10.9.0.2:22");
        let keys = |name: &str| key(if name == "p1" { ALICE } else { BOB });
        let (mut same, mut other) = (0, 0);
        for line in text.lines() {
            let f = fields(line);
            let int = |name: &str| f[name].parse::<u64>().unwrap();
            // A number of the model stands for 2^32 / N numbers of the code.
            let n = int("n");
            assert!(n.is_power_of_two() && n <= 1 << 32, "{line}");
            let unit = (1u64 << 32) / n;
            let (old, new) = (keys(&f["old"]), keys(&f["new"]));
            if f["old"] != f["new"] {
                other += 1;
                continue;
            }
            same += 1;
            // Two clocks: one of about the year 2027, and one at which
            // the ticks go round soon after the old connection began.
            let wraps = ((1u64 << 32) - unit) << 6;
            for start in [1_796_000_000_000_000_000 & !63, wraps + (7 << 38 << 6)] {
                let ns = |born: u64| start + born * unit * 64;
                let isn_old = at(&old, local, remote, ns(int("born_old")));
                let isn_new = at(&new, local, remote, ns(int("born_new")));
                let rcv = isn_old.wrapping_add((int("used") * unit) as u32);
                let model = |a: &str, b: &str| ((int(a) + n - int(b)) % n * unit) as u32;
                assert_eq!(isn_new.wrapping_sub(isn_old), model("isn_new", "isn_old"), "{line}");
                assert_eq!(rcv.wrapping_sub(isn_new), model("rcv", "isn_new"), "{line}");
                assert_eq!(takes(&f["peer"], isn_new, rcv), f["taken"] == "TRUE", "{line}");
            }
            assert!(f["killed"] == "FALSE" || (f["peer"] == "linux" && f["taken"] == "FALSE"), "{line}");
        }
        assert!(same > 0 && other > 0, "the model has SYNs of both kinds");
        println!(
            "{same} SYNs of the same key and {other} of another, held to {}",
            std::path::Path::new(&path).display()
        );
    }
}
