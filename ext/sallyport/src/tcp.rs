//! The TCP side of a tunnel is smoltcp's stack and, for each connection,
//! a Unix socket pair. Ruby holds one end of the pair, which is a
//! descriptor that it can select on and give to OpenSSL. The stack holds
//! the other end, and moves bytes between it and the buffers of the TCP
//! socket. The buffers of both are bounded, so each direction has flow
//! control from end to end.
//!
//! This file has the stack: the packets, the listeners, and the loop that
//! turns each connection. conn.rs has what one connection does in a turn.

use crate::config::Config;
use crate::conn::{finish, forsake, status, step, swept, Phase};
use crate::ctl::Ctl;
use crate::isn;
use crate::packet::{ends, rst, syn, without_sack};
use crate::pair::{Pair, PairCalls};
use crate::sock::{Resets, Sock, Socket};
use crate::sys;
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashSet, VecDeque};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

/// The stack's clock goes on by no more than this from one reading to the
/// next. The tunnel's thread reads it several times a second, so a longer
/// time is one in which the thread stood still.
const STEP: Duration = Duration::from_secs(1);
/// The loop passes over every connection this often, whatever has
/// happened to it. That is when the times of a connection are looked
/// at, and when the loop finds what a timer of smoltcp did to a socket.
const CHECK: Duration = Duration::from_millis(250);
/// The epoll set names a pair by the number of its listener with this
/// bit, or by the number of its connection.
const LISTENER: u64 = 1 << 63;
/// One turn of the loop has the sockets send this many rounds of packets
/// at the most, with a packet from each socket in a round.
const EGRESS_ROUNDS: usize = 1024;
/// An outbound connection takes one of this many local ports, of which
/// this is the first. They are the ports that IANA leaves for the purpose.
const FIRST_PORT: u16 = 49152;
pub const PORTS: u16 = 16384;

/// The stack's link is two queues of IP packets.
struct Link {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let r = f(&mut packet);
        self.0.push_back(packet);
        r
    }
}

impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: SInstant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SInstant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

/// A connection has a socket of smoltcp, and is in a phase as conn.rs
/// has it.
struct Conn {
    /// `id` is a number that no other connection of the stack has had.
    /// The connections are kept in the order of their numbers.
    id: u64,
    handle: SocketHandle,
    /// The local port that an outbound connection took.
    local_port: Option<u16>,
    phase: Phase,
    /// Something has happened to the connection since its last pass, so
    /// that a pass may find something to do.
    cause: bool,
    /// The descriptor of the connection's pair that the epoll set
    /// holds, with the events that it watches for.
    watched: Option<(RawFd, libc::c_short)>,
}

// The model "conn" is in conn.rs, with the functions that decide what
// orphan, abort and sweep do to one connection. Some of its lines are in
// this file, beside what the loop does for each connection: in poll,
// turn, orphan, abort and sweep.

/// A SYN to a port meets one of these.
enum Welcome {
    /// Nothing listens on the port, and smoltcp resets the SYN.
    Nobody,
    /// The listener has no room for another connection.
    Full,
    /// The listener made a socket for the SYN.
    Socket,
}

// The model "listen" is of one listener: the sockets that are made for
// the SYNs to its port, the peers that send them, and what Ruby has yet to
// accept. The lines of the model are beside the code that they describe,
// and Ruby's part is in listener.rb.
//
// TLA-listen@0> EXTENDS Naturals
// TLA-listen@0> CONSTANTS Peers,    \* each peer sends SYNs to the port from one address and port
// TLA-listen@0>           Backlog,  \* how many connections the listener lets wait
// TLA-listen@0>           Holds,    \* how many connections the listener's pair holds for Ruby
// TLA-listen@0>           Fault     \* the fault that a variant puts in, or "none"
// TLA-listen@0> \* The listener's pair is the one that ctl.rs describes.
// TLA-listen@0> C == INSTANCE ctl
// TLA-listen@0> \* The state is one record, so that a step says what it changes and no more.
// TLA-listen@0> VARIABLE s
// TLA-listen@0> Start == [
// TLA-listen@0>   c          |-> C!New,  \* Listener.ctl
// TLA-listen@0>   listening  |-> 0,      \* the sockets that listen, and have no connection yet
// TLA-listen@0>   shaking    |-> [p \in Peers |-> 0],      \* the sockets that have answered a SYN of the peer
// TLA-listen@0>   made       |-> [p \in Peers |-> 0],      \* its connections that Ruby has yet to be sent
// TLA-listen@0>   reset      |-> 0,      \* those that the peer then reset, which step has yet to remove
// TLA-listen@0>   given      |-> [p \in Peers |-> 0],      \* those that Ruby was sent
// TLA-listen@0>   refused    |-> [p \in Peers |-> FALSE]]  \* a SYN of the peer was reset
// TLA-listen@0> Init == s = Start
// TLA-listen@0> \* Each step is written as the set of the states that it may lead to, so
// TLA-listen@0> \* that a test can ask the model what may follow a state.
// TLA-listen@0> When(cond, x) == IF cond THEN {x} ELSE {}
// TLA-listen@0> RECURSIVE Sum(_, _)
// TLA-listen@0> Sum(f, S) == IF S = {} THEN 0 ELSE LET p == CHOOSE p \in S : TRUE IN f[p] + Sum(f, S \ {p})
// TLA-listen@0> \* The connections that wait for the listener are those of Phase::Listening.
// TLA-listen@0> \* One that the peer reset waits until step removes it. So a burst of
// TLA-listen@0> \* handshakes that are reset at once has no more sockets than the backlog.
// TLA-listen@0> Waiting(t) == t.listening + Sum(t.shaking, Peers) + Sum(t.made, Peers) + t.reset

struct Listener {
    /// A connection that waits for its listener names it by this, so that
    /// it is not taken for a connection of a later listener on the port.
    id: u64,
    port: u16,
    /// Our end of the pair on which Ruby is sent each connection.
    ctl: Ctl,
    backlog: usize,
    /// Ruby has answered on the pair or closed it, or it is time to
    /// look.
    cause: bool,
    /// The epoll set holds the pair.
    watched: bool,
}

pub struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    link: Link,
    conns: Vec<Conn>,
    listeners: Vec<Listener>,
    /// The key that the connections from the tunnel are numbered with.
    isn: isn::Key,
    /// How many listeners there have been, and how many connections.
    listened: u64,
    made: u64,
    /// The epoll set that holds the pairs of the connections and of the
    /// listeners, and room for the names that it reports.
    set: OwnedFd,
    names: Vec<u64>,
    /// When the loop last passed over every connection.
    checked: Duration,
    local_ports: HashSet<u16>,
    /// A connection from the tunnel may take this many of the ports that
    /// begin at FIRST_PORT.
    ports: u16,
    addrs: Vec<IpAddr>,
    /// The stack's time, and when it was last read.
    clock: Duration,
    read_at: Instant,
    /// Selective acknowledgement is left on offer in the SYNs.
    sack: bool,
    /// The tunnel is closing, and every pair is shut down.
    closing: bool,
    /// The resets of the close.
    resets: Resets,
}

impl Stack {
    /// Makes a stack that keeps its descriptors in `set`, which is an
    /// epoll set that sys::epoll made.
    pub fn new(cfg: &Config, sack: bool, set: OwnedFd) -> Stack {
        let mut link = Link { rx: VecDeque::new(), tx: VecDeque::new(), mtu: cfg.mtu };
        let mut ic = IfaceConfig::new(HardwareAddress::Ip);
        ic.random_seed = u64::from_ne_bytes(sys::random());
        let mut iface = Interface::new(ic, &mut link, SInstant::ZERO);
        iface.update_ip_addrs(|addrs| {
            for addr in &cfg.addrs {
                let len = if addr.is_ipv4() { 32 } else { 128 };
                addrs.push(IpCidr::new(IpAddress::from(*addr), len)).expect("the parser allows no more than fit");
            }
        });
        // The link has no next hop: a packet goes to the peer whose
        // AllowedIPs hold its destination. smoltcp wants a route before it
        // will send, so it is given one for every destination.
        iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1)).expect("room for two routes");
        iface.routes_mut().add_default_ipv6_route(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)).expect("room for two routes");
        Stack {
            iface,
            sockets: SocketSet::new(Vec::new()),
            link,
            isn: isn::Key::derive(&cfg.private),
            conns: Vec::new(),
            listeners: Vec::new(),
            listened: 0,
            made: 0,
            set,
            names: Vec::new(),
            checked: Duration::ZERO,
            local_ports: HashSet::new(),
            ports: PORTS,
            addrs: cfg.addrs.clone(),
            clock: Duration::ZERO,
            read_at: Instant::now(),
            sack,
            closing: false,
            resets: Resets::default(),
        }
    }

    fn now(&mut self) -> SInstant {
        self.time_at(Instant::now())
    }

    /// Returns the stack's time at a moment of the system's clock. Ctrl-Z
    /// stops a process, and the tunnel's thread with it, for minutes at a
    /// time. The stack's clock does not count those minutes. smoltcp would
    /// count them as silence, and would take every peer that was quiet to
    /// be gone.
    fn time_at(&mut self, real: Instant) -> SInstant {
        self.clock += real.saturating_duration_since(self.read_at).min(STEP);
        self.read_at = real;
        SInstant::from_micros(self.clock.as_micros() as i64)
    }

    /// Queues an IP packet that arrived for the stack.
    pub fn receive(&mut self, mut packet: Vec<u8>) {
        if !self.sack {
            without_sack(&mut packet);
        }
        self.link.rx.push_back(packet);
    }

    /// Returns the next IP packet that the stack wants sent.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        let mut packet = self.link.tx.pop_front()?;
        if !self.sack {
            without_sack(&mut packet);
        }
        Some(packet)
    }

    /// Tells Ruby, on its descriptor, why a connection was not begun, and
    /// closes our end.
    pub fn refuse(fd: OwnedFd, code: u8) {
        Pair::new(fd).say(code);
    }

    /// Begins a connection to a TCP port for the socket pair whose end is
    /// `fd`. Ruby learns the outcome from the first byte that it reads
    /// from the pair.
    pub fn connect(&mut self, fd: OwnedFd, addr: IpAddr, port: u16) {
        // A connection leaves from an address of the destination's family.
        // smoltcp does not see to that for IPv6: with no address to use,
        // it would send from the loopback address.
        if !self.addrs.iter().any(|ours| ours.is_ipv4() == addr.is_ipv4()) {
            return Stack::refuse(fd, status::NO_ROUTE);
        }
        // The search for a free port begins at a random one.
        let first = u16::from_ne_bytes(sys::random()) % self.ports;
        let mut ports = (0..self.ports).map(|n| FIRST_PORT + (first + n) % self.ports);
        let Some(local) = ports.find(|port| self.local_ports.insert(*port)) else {
            return Stack::refuse(fd, status::NO_PORT);
        };
        let Some(s) = Sock::connecting(self.iface.context(), &self.isn, addr, port, local) else {
            self.local_ports.remove(&local);
            return Stack::refuse(fd, status::NO_ROUTE);
        };
        let handle = self.sockets.add(s);
        let phase = Phase::Connecting { pair: Pair::new(fd), since: self.clock };
        self.add(handle, Some(local), phase);
    }

    /// Has a connection from the tunnel take its local port from the
    /// first `n` of the range, which the knob `ports` asks for.
    pub fn narrow_ports(&mut self, n: u16) {
        self.ports = n.clamp(1, PORTS);
    }

    /// Adds a connection, which has cause for its first pass.
    fn add(&mut self, handle: SocketHandle, local_port: Option<u16>, phase: Phase) {
        self.made += 1;
        self.conns.push(Conn { id: self.made, handle, local_port, phase, cause: true, watched: None });
    }

    /// Listens on a TCP port. `ctl` is our end of the pair on which Ruby
    /// is told whether the port was free, and is then sent each
    /// connection.
    pub fn listen(&mut self, ctl: OwnedFd, port: u16, backlog: usize) {
        // Ruby may have closed a listener on this port a moment ago.
        self.reap();
        let ctl = Ctl::new(ctl);
        // Ruby reads the status, or the end of the pair if the status
        // could not be sent. So a listener that Ruby cannot be told of is
        // not kept.
        let free = !self.listeners.iter().any(|l| l.port == port);
        if ctl.say(if free { status::OK } else { status::IN_USE }) && free {
            self.listened += 1;
            // The pair is watched for Ruby accepting a connection and for
            // Ruby closing the listener.
            let watched = sys::watch(self.set.as_raw_fd(), ctl.raw(), libc::POLLIN, LISTENER | self.listened, false);
            self.listeners.push(Listener { id: self.listened, port, ctl, backlog, cause: false, watched });
        }
    }

    /// Stops the listening on each port whose listener Ruby has closed. A
    /// connection that Ruby was not sent then finds no listener, and is
    /// reset at its next step.
    fn reap(&mut self) {
        self.listeners.retain(|l| !l.ctl.ended());
    }

    // TLA-listen> \* welcome and pump have the pair count the answers that Ruby has sent.
    // TLA-listen> Credit(t) == IF Fault = "uncounted" THEN t ELSE [t EXCEPT !.c = C!Credited(@)]
    // TLA-listen> \* welcome says one of these for a SYN whose connection no socket has. A
    // TLA-listen> \* listener has room until the connections that Ruby has not accepted, and
    // TLA-listen> \* those that wait for the listener, are as many as its backlog.
    // TLA-listen> Welcome(t) == LET waiting == IF Fault = "counts no handshakes" THEN 0 ELSE Waiting(t)
    // TLA-listen>               IN IF C!Ended(t.c) THEN "nobody"
    // TLA-listen>                  ELSE IF Credit(t).c.unaccepted + waiting >= Backlog THEN "full"
    // TLA-listen>                  ELSE "socket"
    /// Makes a socket for a SYN to a port, if the port is listened on and
    /// its listener has room. A listener has room until the connections
    /// that Ruby has not accepted, and the handshakes under way, are as
    /// many as its backlog. smoltcp keeps no queue of them: a socket takes
    /// one connection.
    fn welcome(&mut self, port: u16) -> Welcome {
        let Some(l) = self.listeners.iter_mut().find(|l| l.port == port) else { return Welcome::Nobody };
        // Ruby may have closed the listener a moment ago. A listener that
        // is still open after the credit was open while credit read it, so
        // the count holds.
        l.ctl.credit();
        if l.ctl.ended() {
            return Welcome::Nobody;
        }
        let waits = |c: &&Conn| matches!(c.phase, Phase::Listening { listener, .. } if listener == l.id);
        let pending = l.ctl.unaccepted() + self.conns.iter().filter(waits).count();
        if pending >= l.backlog {
            return Welcome::Full;
        }
        let Some(s) = Sock::listening(port) else { return Welcome::Full };
        let handle = self.sockets.add(s);
        let phase = Phase::Listening { listener: l.id, since: self.clock };
        self.add(handle, None, phase);
        Welcome::Socket
    }

    // TLA-listen> \* Stack::has
    // TLA-listen> Has(t, p) == t.shaking[p] + t.made[p] + t.given[p] > 0
    /// Says whether a socket already has the connection between these two
    /// ends.
    fn has(&self, from: SocketAddr, to: SocketAddr) -> bool {
        self.conns.iter().any(|c| Sock::has(self.sockets.get::<Socket>(c.handle), from, to))
    }

    // TLA-listen> \* smoltcp gives a SYN to the first socket that will take it. A socket
    // TLA-listen> \* that has the peer's connection takes the SYN, and stays as it is. A
    // TLA-listen> \* socket that listens takes any SYN. The model does not say which socket
    // TLA-listen> \* is the first. smoltcp resets a SYN that no socket takes.
    // TLA-listen> Takes(u, p) == When(Has(u, p), u)
    // TLA-listen>           \cup When(u.listening > 0, [u EXCEPT !.listening = @ - 1, !.shaking[p] = @ + 1])
    // TLA-listen> Smoltcp(u, p) == IF Takes(u, p) = {} THEN {[u EXCEPT !.refused[p] = TRUE]} ELSE Takes(u, p)
    // TLA-listen> \* A SYN arrives. If no socket has its connection, ingress asks welcome,
    // TLA-listen> \* which makes a socket for it or has it dropped. No socket has the
    // TLA-listen> \* connection of a SYN that is for no address of the tunnel. smoltcp gives
    // TLA-listen> \* a good SYN to a socket, and gives one that is for no address of the
    // TLA-listen> \* tunnel to none. ingress then removes each socket that still listens.
    // TLA-listen> SynTo(r, p, good) ==
    // TLA-listen>   LET fresh == ~good \/ ~Has(r, p) \/ Fault = "takes twice"
    // TLA-listen>       w == IF fresh THEN Welcome(r) ELSE "none"
    // TLA-listen>       t == IF fresh /\ r.c.open THEN Credit(r) ELSE r
    // TLA-listen>       u == IF w = "socket" THEN [t EXCEPT !.listening = @ + 1] ELSE t
    // TLA-listen>   IN IF w = "full" /\ Fault # "resets when full" THEN {t}
    // TLA-listen>      ELSE {IF w = "socket" /\ Fault # "keeps its socket" THEN Unlisten(v) ELSE v :
    // TLA-listen>            v \in (IF good THEN Smoltcp(u, p) ELSE {u})}
    // TLA-listen> Syn(p, good) == s' \in SynTo(s, p, good)
    // TLA-listen> \* A reset arrives. smoltcp does not close a socket that had answered the
    // TLA-listen> \* peer's SYN: it has the socket listen again, and ingress removes it. An
    // TLA-listen> \* established connection that Ruby was not sent is closed. It has the
    // TLA-listen> \* peer's connection no more, and it holds its place until step removes it.
    // TLA-listen> \* One that Ruby was sent is closed too, and the listener has no more to do
    // TLA-listen> \* with it.
    // TLA-listen> RstTo(r, p) == {IF Fault = "keeps listeners" THEN v ELSE Unlisten(v) :
    // TLA-listen>                   v \in When(r.shaking[p] > 0, [r EXCEPT !.shaking[p] = @ - 1, !.listening = @ + 1])
    // TLA-listen>                         \cup When(r.made[p] > 0, [r EXCEPT !.made[p] = @ - 1, !.reset = @ + 1])
    // TLA-listen>                         \cup When(r.given[p] > 0, [r EXCEPT !.given[p] = @ - 1])
    // TLA-listen>                         \cup When(~Has(r, p), r)}
    // TLA-listen> Rst(p) == s' \in RstTo(s, p)
    /// Gives the stack the packets that arrived. They go in one at a
    /// time, so that each SYN of a burst finds a socket of its own
    /// listening.
    fn ingress(&mut self) {
        while let Some(packet) = self.link.rx.front() {
            // A SYN arrives twice when its answer was lost or was slow.
            // smoltcp gives a SYN to the first socket that will take it,
            // and a listening socket takes any. So the second copy gets no
            // socket, and is left to the one that the first copy got.
            let fresh = syn(packet).filter(|(from, to)| !self.has(*from, *to));
            let reset = rst(packet);
            // The connection that the packet is for has cause for a
            // pass. It is found before smoltcp has the packet: a socket
            // that is reset has its ends no more. A packet that this
            // file cannot read is one that smoltcp gives to no socket.
            if let Some((from, to)) = ends(packet) {
                let sockets = &self.sockets;
                let theirs = |c: &&mut Conn| Sock::has(sockets.get::<Socket>(c.handle), from, to);
                if let Some(c) = self.conns.iter_mut().find(theirs) {
                    c.cause = true;
                }
            }
            let made = match fresh.map(|(_, to)| self.welcome(to.port())) {
                // smoltcp would reset a SYN that finds no socket, and its
                // sender would take that to mean that nothing listens. A
                // SYN that the backlog has no room for is dropped, as
                // Linux drops it, and its sender tries again.
                Some(Welcome::Full) => {
                    self.link.rx.pop_front();
                    continue;
                }
                Some(Welcome::Socket) => true,
                Some(Welcome::Nobody) | None => false,
            };
            let now = self.now();
            self.iface.poll_ingress_single(now, &mut self.link, &mut self.sockets);
            // A socket that listens now would take the next SYN to the
            // port, whatever connection that one belonged to, and it would
            // hold a place in the backlog. It is the socket that was made
            // for this SYN, if smoltcp gave the SYN to another. Or the
            // packet reset a handshake that the socket had answered:
            // smoltcp does not close such a socket, and has it listen
            // again.
            if made || reset {
                self.unlisten();
            }
        }
    }

    // TLA-listen@40> Unlisten(u) == [u EXCEPT !.listening = 0]
    /// Removes each socket that listens, and its connection.
    fn unlisten(&mut self) {
        let sockets = &mut self.sockets;
        self.conns.retain(|c| {
            let listens = matches!(c.phase, Phase::Listening { .. }) && Sock::listens(sockets.get::<Socket>(c.handle));
            if listens {
                sockets.remove(c.handle);
            }
            !listens
        });
    }

    // TLA-listen@60> \* The peer finishes the handshake, or step gives the handshake up when
    // TLA-listen@60> \* it is SYN_WAIT old.
    // TLA-listen@60> AckTo(r, p) == When(r.shaking[p] > 0, [r EXCEPT !.shaking[p] = @ - 1, !.made[p] = @ + 1])
    // TLA-listen@60> GivesUpTo(r, p) == When(r.shaking[p] > 0, [r EXCEPT !.shaking[p] = @ - 1])
    // TLA-listen@60> Ack(p) == s' \in AckTo(s, p)
    // TLA-listen@60> GivesUp(p) == s' \in GivesUpTo(s, p)
    // TLA-listen@60> \* step sends Ruby a connection that is established, and counts it. A
    // TLA-listen@60> \* connection that finds the pair full waits for a later turn. step
    // TLA-listen@60> \* resets what waits for a listener that Ruby has closed.
    // TLA-listen@60> HandTo(r, p) ==
    // TLA-listen@60>        When(C!Sends(r.c) = "ok" /\ r.made[p] > 0,
    // TLA-listen@60>             [r EXCEPT !.made[p] = @ - 1, !.given[p] = @ + 1, !.c = C!Sent(@)])
    // TLA-listen@60>   \cup When(C!Sends(r.c) = "gone" /\ r.made[p] > 0, [r EXCEPT !.made[p] = @ - 1])
    // TLA-listen@60>   \cup When(~r.c.open /\ r.shaking[p] > 0, [r EXCEPT !.shaking[p] = @ - 1])
    // TLA-listen@60> Hand(p) == s' \in HandTo(s, p)
    // TLA-listen@60> \* step removes a connection that the peer reset.
    // TLA-listen@60> ClearsTo(r) == When(r.reset > 0, [r EXCEPT !.reset = @ - 1])
    // TLA-listen@60> Clears == s' \in ClearsTo(s)
    // TLA-listen@60> \* A connection that Ruby was sent ends, and its socket goes.
    // TLA-listen@60> EndsTo(r, p) == When(r.given[p] > 0, [r EXCEPT !.given[p] = @ - 1])
    // TLA-listen@60> Ends(p) == s' \in EndsTo(s, p)
    // TLA-listen@60> \* pump counts Ruby's answers at each turn.
    // TLA-listen@60> CountsTo(r) == When(r.c.open /\ r.c.answers > 0 /\ Credit(r) # r, Credit(r))
    // TLA-listen@60> Counts == s' \in CountsTo(s)
    // TLA-listen@60> \* Ruby accepts a connection when it likes, and may close the listener at
    // TLA-listen@60> \* any time.
    // TLA-listen@60> AcceptTo(r) == {[r EXCEPT !.c = c] : c \in C!Accepts(r.c)}
    // TLA-listen@60> CloseTo(r) == {[r EXCEPT !.c = c] : c \in C!Closes(r.c)}
    // TLA-listen@60> Accept == s' \in AcceptTo(s)
    // TLA-listen@60> Close == s' \in CloseTo(s)

    /// Returns how many connections there are: those that the stack is
    /// making, and those that are made and have not ended.
    pub fn connections(&self) -> usize {
        self.conns.iter().filter(|c| !matches!(c.phase, Phase::Listening { .. } | Phase::Dead)).count()
    }

    /// Describes every connection in a line, which is what the stack
    /// knows of it. With `detail`, a second line is smoltcp's account of
    /// the socket, which is a long one.
    pub fn describe(&self, text: &mut String, detail: bool) {
        for c in &self.conns {
            let (phase, pair) = match &c.phase {
                Phase::Connecting { pair, .. } => ("connecting", Some(pair)),
                Phase::Listening { .. } => ("listening", None),
                Phase::Open(open) => ("open", Some(&open.pair)),
                Phase::Dead => ("dead", None),
            };
            let (tail, left) = match &c.phase {
                Phase::Open(open) => (open.tail.len(), open.left.is_some()),
                _ => (0, false),
            };
            let s = self.sockets.get::<Socket>(c.handle);
            let _ = writeln!(
                text,
                "{phase} {}, {} waiting in the pair{}{}{}",
                Sock::describe(s, tail),
                pair.map_or(0, Pair::waiting),
                if pair.is_some_and(Pair::done) { ", no more comes from Ruby" } else { "" },
                if pair.is_some_and(Pair::told) { ", the peer has ended its stream" } else { "" },
                if left { ", Ruby is gone" } else { "" },
            );
            if detail {
                let _ = writeln!(text, "  {s:?}");
            }
        }
    }

    // TLA-conn> \* Every turn of the loop has each socket send what it owes.
    // TLA-conn> Dispatch == s.phase # "removed" /\ K!Owes(s.k) /\ s' = [s EXCEPT !.k = K!Sent(@)]
    /// Has every socket send what it has to send.
    pub fn poll(&mut self) {
        let now = self.now();
        // smoltcp's poll sends until no socket has more to send. A socket
        // whose timer did not move would keep it there for ever, so the
        // rounds are counted. What is left goes at the next turn.
        for _ in 0..EGRESS_ROUNDS {
            if self.iface.poll_egress(now, &mut self.link, &mut self.sockets) == PollResult::None {
                break;
            }
        }
    }

    // TLA-conn@70> \* A turn makes a pass over this connection when something has happened
    // TLA-conn@70> \* to it: a packet, a time of its own, or what poll would report of its
    // TLA-conn@70> \* pair. That is Wake. The loop also passes over every connection four
    // TLA-conn@70> \* times a second, whatever has happened, and Turn is that pass.
    // TLA-conn@70> Turn == s.at = "idle" /\ s.phase \in Live /\ s' = [s EXCEPT !.at = First(s), !.kick = FALSE]
    // TLA-conn@70> Wake == (s.kick \/ FdReady(s)) /\ Turn
    // TLA-conn@70> Step == s.at # "idle" /\ s' = StepAt(s)
    /// Takes in the packets that arrived, moves on each connection that
    /// has cause, has every socket send what it has to send, and removes
    /// the connections that owe the peer nothing more. So an ACK tells
    /// the peer of the room that there is once Ruby has been given its
    /// bytes, and what Ruby wrote leaves in the turn that took it.
    ///
    /// A connection has cause for a pass when a packet arrived for it,
    /// when the epoll set reports its pair or the pair of the listener
    /// that it waits for, and four times a second. A pass over any other
    /// connection would change nothing, as NoMissedWake says in the
    /// model, and it would cost a read and a poll.
    ///
    /// A turn leaves each connection at rest. Nothing more happens to one
    /// until a packet arrives for it, Ruby does what poll reports of its
    /// pair or its listener, or a timer runs out. So the caller may wait
    /// for the first of those.
    pub fn turn(&mut self) {
        // The connections' times are judged by the clock as it is now.
        self.now();
        self.ingress();
        self.pump();
        self.poll();
        // A dead connection's socket owes the peer one packet at the most,
        // a reset or the ACK of the peer's FIN, and it delays neither. So
        // the first round has sent that packet, and the socket goes now,
        // whatever the other sockets have left to send
        // (`a_connection_that_ends_goes_though_another_has_more_to_send`).
        // The resets of a close are more than one, and the socket stays
        // until the last has left.
        self.sweep();
    }

    // TLA-conn> \* The tunnel is closing. orphan leaves no listener, and gives every
    // TLA-conn> \* connection cause for a pass, so the loop turns at once.
    // TLA-conn> Orphan == /\ s.at = "idle" /\ ~s.closing /\ s.phase # "removed"
    // TLA-conn>           /\ s' = [s EXCEPT !.closing = TRUE, !.kick = TRUE,
    // TLA-conn>                             !.listens = @ /\ s.phase # "listening", !.p = Forsaken(s)]
    /// Stops the listening, and leaves every connection as it would be if
    /// Ruby had closed its end. The tunnel is closing.
    pub fn orphan(&mut self) {
        // A connection that Ruby was not sent finds no listener, and is
        // reset at its next step.
        self.listeners.clear();
        self.closing = true;
        for c in &mut self.conns {
            c.cause = true;
            forsake(&mut c.phase);
        }
    }

    /// Says whether every connection has ended, and its socket has sent
    /// what it owed.
    pub fn finished(&self) -> bool {
        self.conns.is_empty()
    }

    // TLA-conn> \* The linger is over, and abort resets each connection that has not
    // TLA-conn> \* ended. The loop goes on, and sends what every socket owes.
    // TLA-conn> Finish == /\ s.at = "idle" /\ s.closing /\ s.phase \in Live
    // TLA-conn>           /\ s' = Dead([s EXCEPT !.k = Aborted(s)])
    /// Resets every connection that has not ended, as Sock::reset does,
    /// and closes our end of its pair. The resets leave at the turns that
    /// follow, and the sweep removes each connection when its socket has
    /// sent them. Returns how long the tunnel is to serve on after the
    /// resets of the close, these and those of the linger, if it is to.
    pub fn abort(&mut self) -> Option<Duration> {
        let (sockets, book) = (&mut self.sockets, &mut self.resets);
        for c in &mut self.conns {
            finish(&mut c.phase, || Sock::reset(sockets.get_mut::<Socket>(c.handle), self.clock, book));
        }
        self.resets.hold()
    }

    /// Returns how long the stack can wait before its next timer.
    pub fn poll_delay(&mut self) -> Option<Duration> {
        let now = self.now();
        self.iface.poll_delay(now, &self.sockets).map(|d| Duration::from_micros(d.total_micros()))
    }

    /// Marks what has cause for a pass, beyond what the packets gave.
    /// That is each pair that the epoll set reports, everything when it is
    /// time to look at everything, and each connection that waits for a
    /// listener that has cause.
    fn stir(&mut self) {
        sys::ready(self.set.as_raw_fd(), &mut self.names, self.conns.len() + self.listeners.len());
        for name in &self.names {
            if name & LISTENER != 0 {
                if let Some(l) = self.listeners.iter_mut().find(|l| l.id == name & !LISTENER) {
                    l.cause = true;
                }
            } else if let Ok(at) = self.conns.binary_search_by_key(name, |c| c.id) {
                self.conns[at].cause = true;
            }
        }
        if self.clock.saturating_sub(self.checked) >= CHECK {
            self.checked = self.clock;
            self.listeners.iter_mut().for_each(|l| l.cause = true);
            self.conns.iter_mut().for_each(|c| c.cause = true);
        }
        // Ruby may have accepted connections, or closed a listener. A
        // connection that waits for such a listener has cause too: there
        // may be room for it now, or nobody to take it.
        let stirred: Vec<u64> = self.listeners.iter().filter(|l| l.cause).map(|l| l.id).collect();
        for c in &mut self.conns {
            c.cause |= matches!(c.phase, Phase::Listening { listener, .. } if stirred.contains(&listener));
        }
    }

    /// Moves each connection that has cause as far as it will go. A
    /// connection that waits for a listener is stepped after the listener.
    fn pump(&mut self) {
        self.stir();
        let set = self.set.as_raw_fd();
        let mut stirred = Vec::new();
        for l in self.listeners.iter_mut().filter(|l| l.cause) {
            l.cause = false;
            // The set is asked again for a pair that it refused.
            l.watched = l.watched || sys::watch(set, l.ctl.raw(), libc::POLLIN, LISTENER | l.id, false);
            l.ctl.credit();
            stirred.push(l.id);
        }
        self.listeners.retain(|l| !(stirred.contains(&l.id) && l.ctl.ended()));
        for c in self.conns.iter_mut().filter(|c| c.cause) {
            c.cause = false;
            let s = self.sockets.get_mut::<Socket>(c.handle);
            // The step takes the phase, and gives back the phase to go on
            // in.
            let phase = std::mem::replace(&mut c.phase, Phase::Dead);
            // A connection that a peer made goes to Ruby on the pair of
            // its listener, unless Ruby has closed that listener.
            let ctl = match phase {
                Phase::Listening { listener, .. } => {
                    self.listeners.iter_mut().find(|l| l.id == listener).map(|l| &mut l.ctl)
                }
                _ => None,
            };
            c.phase = step(phase, s, ctl, self.clock, self.closing.then_some(&mut self.resets));
            // The set is told what to watch the pair for from now on. A
            // pair that is closed has left the set by itself. A pair that
            // the set refused is not recorded, so the next pass asks the
            // set to add it again.
            let watch = c.phase.watch(|tail| Sock::asks(s, tail)).map(|p| (p.fd, p.events));
            c.watched = match (c.watched, watch) {
                (was, now) if was == now => now,
                (was, Some((fd, events))) => {
                    let change = was.is_some_and(|(old, _)| old == fd);
                    sys::watch(set, fd, events, c.id, change).then_some((fd, events))
                }
                (Some((fd, _)), None) if !matches!(c.phase, Phase::Dead) => {
                    sys::unwatch(set, fd);
                    None
                }
                _ => None,
            };
        }
    }

    // TLA-conn> \* sweep does not wait for what the other sockets have to send.
    // TLA-conn> Sweep == Swept(s) /\ Fault # "waits for the others" /\ s' = [s EXCEPT !.phase = "removed"]
    /// Removes each dead connection whose socket owes the peer nothing.
    /// The socket has just sent the packet that it owed, if it owed one,
    /// so the socket of a connection that ended in this turn goes in this
    /// turn (`a_dead_connection_stays_until_its_socket_owes_nothing`).
    fn sweep(&mut self) {
        let (sockets, ports, cx) = (&mut self.sockets, &mut self.local_ports, self.iface.context());
        self.conns.retain(|c| {
            if !swept(&c.phase, || Sock::owes(sockets.get::<Socket>(c.handle), cx)) {
                return true;
            }
            sockets.remove(c.handle);
            if let Some(port) = c.local_port {
                ports.remove(&port);
            }
            false
        });
    }

    /// Returns the descriptor that poll should watch for the
    /// connections and the listeners. It is the epoll set, which poll
    /// reports as readable while a pair in it has an event.
    pub fn poll_fd(&self) -> RawFd {
        self.set.as_raw_fd()
    }
}

// The model "listen" has two peers, and a backlog of one connection.
//
// TLA-listen@90> Next == \/ \E p \in Peers : Syn(p, TRUE) \/ Syn(p, FALSE) \/ Rst(p) \/ Ack(p) \/ GivesUp(p)
// TLA-listen@90>         \/ \E p \in Peers : Hand(p) \/ Ends(p)
// TLA-listen@90>         \/ Accept \/ Counts \/ Clears \/ Close
// TLA-listen@90> \* The stack counts and steps when it can, and gives up each handshake
// TLA-listen@90> \* that its peer leaves. The peers and Ruby owe nothing.
// TLA-listen@90> Spec == Init /\ [][Next]_s /\ WF_s(Counts) /\ WF_s(Clears) /\ \A p \in Peers : WF_s(Hand(p)) /\ WF_s(GivesUp(p))
// TLA-listen@90>
// TLA-listen@90> \* No more than the backlog are pending: the connections that Ruby has not
// TLA-listen@90> \* accepted, and those that wait for the listener.
// TLA-listen@90> Bounded == s.c.unaccepted + Waiting(s) <= Backlog
// TLA-listen@90> \* The listener's count is of the connections that Ruby has yet to take,
// TLA-listen@90> \* and of those that it has taken and credit has yet to count.
// TLA-listen@90> Exact == s.c.unaccepted = s.c.queued + s.c.answers
// TLA-listen@90> \* The pair has no more to hold each way than the backlog. Where it
// TLA-listen@90> \* holds as many, no connection waits for room in it. ctl.rs shows that
// TLA-listen@90> \* of a pair with the buffer that Linux gives one by default.
// TLA-listen@90> Fits == s.c.queued <= Backlog /\ s.c.answers <= Backlog
// TLA-listen@90> \* No socket listens between two packets. One that did would take the
// TLA-listen@90> \* next SYN to the port, whatever connection that SYN belonged to.
// TLA-listen@90> NoStray == s.listening = 0
// TLA-listen@90> \* A peer has one socket for its connection, however often its SYN arrives.
// TLA-listen@90> OnePerPeer == \A p \in Peers : s.shaking[p] + s.made[p] + s.given[p] <= 1
// TLA-listen@90> \* A SYN is reset only when nothing listens. One that the backlog has no
// TLA-listen@90> \* room for gets no answer, and its sender tries again.
// TLA-listen@90> FullIsSilent == [][\A p \in Peers : s'.refused[p] /\ ~s.refused[p] => ~s.c.open]_s
// TLA-listen@90> \* No place in the backlog is held for ever. A handshake ends, a
// TLA-listen@90> \* connection that is established is sent to Ruby, and Ruby's answers are
// TLA-listen@90> \* counted.
// TLA-listen@90> Shaken == \A p \in Peers : s.shaking[p] > 0 ~> s.shaking[p] = 0
// TLA-listen@90> Handed == \A p \in Peers : s.made[p] > 0 ~> s.made[p] = 0
// TLA-listen@90> Counted == s.c.answers > 0 ~> s.c.answers = 0 \/ ~s.c.open
// TLA-listen@90>
// TLA-listen@90> \* tools/tla writes the elements of Moves for the last test in this file,
// TLA-listen@90> \* which holds the stack to the model. An element is a step that the model
// TLA-listen@90> \* has from the state, and a state that the step may lead to. Each has the
// TLA-listen@90> \* constants of its configuration, so one file holds the elements of them
// TLA-listen@90> \* all. The step "init" is the stack as it begins.
// TLA-listen@90> Move(act, p, good, to) ==
// TLA-listen@90>   {[backlog |-> Backlog, holds |-> Holds, peers |-> Sum([q \in Peers |-> 1], Peers),
// TLA-listen@90>     act |-> act, p |-> p, good |-> good, from |-> s, to |-> t] : t \in to}
// TLA-listen@90> Moves == UNION ({Move("syn", p, g, SynTo(s, p, g)) : p \in Peers, g \in BOOLEAN}
// TLA-listen@90>                 \cup {Move("rst", p, FALSE, RstTo(s, p)) : p \in Peers}
// TLA-listen@90>                 \cup {Move("ack", p, FALSE, AckTo(s, p)) : p \in Peers}
// TLA-listen@90>                 \cup {Move("givesup", p, FALSE, GivesUpTo(s, p)) : p \in Peers}
// TLA-listen@90>                 \cup {Move("hand", p, FALSE, HandTo(s, p)) : p \in Peers}
// TLA-listen@90>                 \cup {Move("ends", p, FALSE, EndsTo(s, p)) : p \in Peers}
// TLA-listen@90>                 \cup {Move("counts", "none", FALSE, CountsTo(s)),
// TLA-listen@90>                        Move("clears", "none", FALSE, ClearsTo(s)),
// TLA-listen@90>                        Move("accept", "none", FALSE, AcceptTo(s)),
// TLA-listen@90>                        Move("close", "none", FALSE, CloseTo(s)),
// TLA-listen@90>                        Move("init", "none", FALSE, When(s = Start, s))})
//
// TLA-listen.cfg> SPECIFICATION Spec
// TLA-listen.cfg> CONSTANTS Peers = {"p1", "p2"}
// TLA-listen.cfg>   Backlog = 1
// TLA-listen.cfg>   Holds = 2
// TLA-listen.cfg>   Fault = "none"
// TLA-listen.cfg> INVARIANTS Bounded Exact Fits NoStray OnePerPeer
// TLA-listen.cfg> PROPERTIES FullIsSilent Shaken Handed Counted
// TLA-listen.cfg> CHECK_DEADLOCK FALSE
//
// It is checked with room for two connections too, and with a third peer.
//
// TLA-listen.cfg/two> Backlog = 2
// TLA-listen.cfg/three> Peers = {"p1", "p2", "p3"}
// TLA-listen.cfg/three> Backlog = 2
//
// A pair may hold fewer connections than the backlog, as it does where the
// system's socket buffers are small. A connection then waits until Ruby
// takes one, and Ruby owes nothing. So this variant leaves out Handed,
// which says that the wait ends.
//
// TLA-listen.cfg/small-pair> Backlog = 2
// TLA-listen.cfg/small-pair> Holds = 1
// TLA-listen.cfg/small-pair> PROPERTIES FullIsSilent Shaken Counted
//
// Each of these variants has a fault that the code avoids, and the model
// finds each. A SYN is given a socket though a socket has its connection:
//
// TLA-listen.cfg/takes-twice!OnePerPeer> Fault = "takes twice"
//
// A socket that listens again after a reset is kept:
//
// TLA-listen.cfg/keeps-listeners!OnePerPeer> Fault = "keeps listeners"
//
// A socket is kept though smoltcp gave it no SYN:
//
// TLA-listen.cfg/keeps-its-socket!OnePerPeer> Fault = "keeps its socket"
//
// A SYN that the backlog has no room for goes to smoltcp, which resets it:
//
// TLA-listen.cfg/resets-when-full!FullIsSilent> Fault = "resets when full"
//
// The handshakes under way are not counted against the backlog:
//
// TLA-listen.cfg/counts-no-handshakes!Bounded> Fault = "counts no handshakes"
//
// Ruby's answers are not counted:
//
// TLA-listen.cfg/uncounted!Counted> Fault = "uncounted"

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::conn::{FIN_WAIT, SYN_WAIT};
    use crate::sock::{
        Opening, SockCalls, HOLD_LEAST, HOLD_MOST, RECV_BUF, RESET_GAP, RESET_SLOTS, SEND_BUF, TCP_TIMEOUT,
    };
    use crate::tlc::fields;
    use smoltcp::socket::tcp;
    use smoltcp::time::Duration as SDuration;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    const A: &str = "10.9.0.1";
    const B: &str = "10.9.0.2";

    fn cfg(addr: &str) -> Config {
        let key = crate::keys::encode(&[1; 32]);
        config::parse(&format!("[Interface]\nPrivateKey = {key}\nAddress = {addr}")).unwrap()
    }

    fn stack(addr: &str) -> Stack {
        Stack::new(&cfg(addr), false, sys::epoll().unwrap())
    }

    /// Begins a connection, and returns Ruby's end of its pair.
    fn connect(stack: &mut Stack, addr: &str, port: u16) -> UnixStream {
        let (ours, theirs) = sys::socketpair(libc::SOCK_STREAM).unwrap();
        stack.connect(ours, addr.parse().unwrap(), port);
        let theirs = UnixStream::from(theirs);
        theirs.set_nonblocking(true).unwrap();
        theirs
    }

    /// Listens on a port, and returns Ruby's end of the listener's pair.
    /// std has no type for a socket of the pair's kind, and UnixDatagram
    /// sends and receives a message on one well enough.
    fn listen(stack: &mut Stack, port: u16, backlog: usize) -> UnixDatagram {
        let (ours, theirs) = sys::socketpair(libc::SOCK_SEQPACKET).unwrap();
        stack.listen(ours, port, backlog);
        let theirs = UnixDatagram::from(theirs);
        theirs.set_nonblocking(true).unwrap();
        theirs
    }

    /// Returns the next message on a listener's pair. The descriptor that
    /// came with it is not taken, and so is closed.
    fn message(ruby: &UnixDatagram) -> Option<Vec<u8>> {
        let mut buf = [0; 64];
        ruby.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }

    /// Returns what Ruby can read now, and whether the stream has ended.
    fn read(ruby: &mut UnixStream) -> (Vec<u8>, bool) {
        let mut all = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match ruby.read(&mut buf) {
                Ok(0) => return (all, true),
                Ok(n) => all.extend(&buf[..n]),
                Err(_) => return (all, false),
            }
        }
    }

    /// Carries packets between two stacks until neither has more to do.
    fn settle(a: &mut Stack, b: &mut Stack) {
        loop {
            a.turn();
            b.turn();
            let mut moved = false;
            while let Some(packet) = a.transmit() {
                b.receive(packet);
                moved = true;
            }
            while let Some(packet) = b.transmit() {
                a.receive(packet);
                moved = true;
            }
            if !moved {
                break;
            }
        }
    }

    /// Takes the next connection from a listener's pair, and returns
    /// Ruby's end of it.
    fn accept(listener: &UnixDatagram) -> UnixStream {
        let (mut from, mut control) = ([0u8; 64], [0u64; 4]);
        let mut iov = libc::iovec { iov_base: from.as_mut_ptr().cast(), iov_len: from.len() };
        let fd = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            assert!(libc::recvmsg(listener.as_raw_fd(), &raw mut msg, 0) > 0);
            let header = libc::CMSG_FIRSTHDR(&raw const msg);
            assert!(!header.is_null() && (*header).cmsg_type == libc::SCM_RIGHTS);
            libc::CMSG_DATA(header).cast::<RawFd>().read_unaligned()
        };
        listener.send(&[0]).unwrap();
        let ruby = unsafe { UnixStream::from_raw_fd(fd) };
        ruby.set_nonblocking(true).unwrap();
        ruby
    }

    /// Makes a connection from A to a listener on B, and returns Ruby's
    /// end of it on each side.
    fn connected(a: &mut Stack, b: &mut Stack) -> (UnixStream, UnixStream) {
        let listener = listen(b, 7, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let mut client = connect(a, B, 7);
        settle(a, b);
        assert_eq!(read(&mut client), (vec![status::OK], false));
        (client, accept(&listener))
    }

    /// Returns the byte at a place in the stream that the tests send.
    fn byte(at: usize) -> u8 {
        (at % 251) as u8
    }

    /// Writes as much more of the stream as Ruby's end takes now, up to
    /// `end`, and returns where it stopped.
    fn write_from(ruby: &mut UnixStream, mut at: usize, end: usize) -> usize {
        while at < end {
            let chunk: Vec<u8> = (at..end.min(at + 65536)).map(byte).collect();
            match ruby.write(&chunk) {
                Ok(n) => at += n,
                Err(_) => break,
            }
        }
        at
    }

    /// Says whether an IPv4 packet is a TCP reset.
    fn is_reset(packet: &[u8]) -> bool {
        packet[9] == 6 && packet[20 + 13] & 0x04 != 0
    }

    #[test]
    fn a_socket_has_the_settings_that_the_stack_gives() {
        let mut a = stack(A);
        let _ruby = connect(&mut a, B, 7);
        let s = a.sockets.get::<Socket>(a.conns[0].handle);
        assert_eq!(s.congestion_control(), tcp::CongestionControl::Cubic);
        assert!(!s.nagle_enabled());
        assert_eq!(s.ack_delay(), None);
        // The model test of the copy of smoltcp gives its sockets the
        // same least retransmission timeout, keep-alive and timeout, in
        // constants of its own.
        assert_eq!(s.min_rto(), SDuration::from_millis(200));
        assert_eq!(s.keep_alive(), Some(SDuration::from_secs(75)));
        assert_eq!(s.timeout(), Some(SDuration::from_secs(300)));
    }

    #[test]
    fn a_syn_is_numbered_by_the_clock_and_the_key_of_the_tunnel() {
        let mut a = stack(A);
        let before = isn::now();
        let _ruby = connect(&mut a, B, 7);
        let after = isn::now();
        a.turn();
        let packet = a.transmit().unwrap();
        let (from, to) = syn(&packet).unwrap();
        let seq = u32::from_be_bytes(packet[24..28].try_into().unwrap());
        // The private key of `cfg` is 32 bytes of 1.
        let first = isn::at(&isn::Key::derive(&[1; 32]), from, to, before);
        assert!(seq.wrapping_sub(first) <= ((after >> 6) - (before >> 6)) as u32);
    }

    #[test]
    fn a_syn_offers_selective_acknowledgement_only_if_the_stack_is_told_to() {
        let key = crate::keys::encode(&[1; 32]);
        let cfg = config::parse(&format!("[Interface]\nPrivateKey = {key}\nAddress = {A}")).unwrap();
        for sack in [false, true] {
            let mut a = Stack::new(&cfg, sack, sys::epoll().unwrap());
            let _ruby = connect(&mut a, B, 7);
            a.turn();
            let syn = a.transmit().unwrap();
            // The options follow 20 bytes of IP header and 20 of TCP.
            assert_eq!(syn[40..].windows(2).any(|option| option == [4, 2]), sack);
        }
    }

    #[test]
    fn a_port_where_nothing_listens_refuses() {
        let (mut a, mut b) = (stack(A), stack(B));
        let mut ruby = connect(&mut a, B, 7);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::REFUSED], true));
        assert!(a.conns.is_empty() && a.local_ports.is_empty());
    }

    #[test]
    fn an_attempt_that_nobody_answers_times_out() {
        let mut a = stack(A);
        let mut ruby = connect(&mut a, B, 7);
        // Nothing takes what A sends, and A's clock is put on a second at
        // a time.
        for _ in 1..SYN_WAIT.as_secs() {
            age(&mut a, Duration::from_secs(1));
            a.turn();
            while a.transmit().is_some() {}
        }
        assert_eq!(read(&mut ruby), (vec![], false), "the attempt has a second left");
        age(&mut a, Duration::from_secs(1));
        a.turn();
        assert_eq!(read(&mut ruby), (vec![status::TIMED_OUT], true));
        assert!(is_reset(&a.transmit().unwrap()) && a.conns.is_empty());
    }

    #[test]
    fn an_attempt_that_is_refused_at_the_last_is_refused() {
        let (mut a, mut b) = (stack(A), stack(B));
        let mut ruby = connect(&mut a, B, 7);
        a.turn();
        while a.transmit().is_some() {}
        // The first SYNs are lost. B has no listener, and resets the SYN
        // that reaches it a second before A would give the attempt up.
        age(&mut a, SYN_WAIT - Duration::from_secs(1));
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::REFUSED], true));
    }

    #[test]
    fn an_attempt_that_ruby_gives_up_is_reset() {
        let mut a = stack(A);
        let ruby = connect(&mut a, B, 7);
        a.turn();
        assert!(!is_reset(&a.transmit().unwrap()), "the SYN goes out");
        drop(ruby);
        a.turn();
        assert!(is_reset(&a.transmit().unwrap()));
        assert!(a.conns.is_empty() && a.local_ports.is_empty());
    }

    #[test]
    fn a_connection_that_ruby_cannot_be_told_of_is_not_kept() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let client = connect(&mut a, B, 7);
        // Ruby's end takes no more, and so not the status. It has not
        // hung up: it may still write.
        client.shutdown(Shutdown::Read).unwrap();
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty(), "A has reset the connection");
        // The reset came in place of the ACK that ends the handshake, so
        // B has no connection to send its listener.
        assert!(b.conns.is_empty() && message(&listener).is_none());
    }

    #[test]
    fn an_address_that_the_tunnel_cannot_connect_from_has_no_route() {
        for (ours, theirs) in [(A, "fd09::2"), ("fd09::1", B), (A, "0.0.0.0")] {
            let mut a = stack(ours);
            let mut ruby = connect(&mut a, theirs, 7);
            assert_eq!(read(&mut ruby), (vec![status::NO_ROUTE], true));
            assert!(a.conns.is_empty() && a.local_ports.is_empty());
        }
    }

    #[test]
    fn each_connection_has_a_local_port_until_none_is_left() {
        let mut a = stack(A);
        let rubies: Vec<UnixStream> = (0..3).map(|_| connect(&mut a, B, 7)).collect();
        let ports: HashSet<u16> = a.conns.iter().filter_map(|c| c.local_port).collect();
        assert_eq!(ports.len(), 3);
        assert!(ports.iter().all(|port| *port >= FIRST_PORT));
        drop(rubies);
        a.local_ports.extend(FIRST_PORT..=u16::MAX);
        let mut ruby = connect(&mut a, B, 7);
        assert_eq!(read(&mut ruby), (vec![status::NO_PORT], true));
    }

    #[test]
    fn a_listener_is_sent_each_connection() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let mut ruby = connect(&mut a, B, 7);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::OK], false));
        assert!(
            b.conns.len() == 1 && matches!(b.conns[0].phase, Phase::Open(_)) && b.listeners[0].ctl.unaccepted() == 1
        );
        let from = format!("{A} {}", a.conns[0].local_port.unwrap());
        assert_eq!(message(&listener), Some(from.into_bytes()));
        // The message was read here without its descriptor. So the pair's
        // other end is closed, and B ends the connection.
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![], true));
        drop(ruby);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    #[test]
    fn a_port_has_one_listener_at_a_time() {
        let mut b = stack(B);
        let first = listen(&mut b, 7, 4);
        let second = listen(&mut b, 7, 4);
        assert_eq!(message(&second), Some(vec![status::IN_USE]));
        assert_eq!(message(&second), Some(vec![]), "and its stream ends");
        drop(first);
        assert_eq!(message(&listen(&mut b, 7, 4)), Some(vec![status::OK]));
        assert_eq!(b.listeners.len(), 1);
    }

    #[test]
    fn a_listener_that_ruby_can_no_longer_answer_on_is_closed() {
        let mut b = stack(B);
        let listener = listen(&mut b, 7, 4);
        // Ruby shuts down its writing and keeps the descriptor. It could
        // answer for no connection, and poll would report the end of what
        // it writes for ever.
        listener.shutdown(std::net::Shutdown::Write).unwrap();
        b.turn();
        assert!(b.listeners.is_empty());
    }

    #[test]
    fn no_more_than_the_backlog_wait_to_be_accepted() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 2);
        // The three SYNs arrive in one burst.
        let mut rubies: Vec<UnixStream> = (0..3).map(|_| connect(&mut a, B, 7)).collect();
        settle(&mut a, &mut b);
        let statuses: Vec<Vec<u8>> = rubies.iter_mut().map(|ruby| read(ruby).0).collect();
        assert_eq!(statuses, [vec![status::OK], vec![status::OK], vec![]], "the third SYN was dropped");
        // Ruby accepts one, and there is room for the third when its SYN
        // is sent again, a second after the first time.
        listener.send(&[0]).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        settle(&mut a, &mut b);
        assert_eq!(read(&mut rubies[2]), (vec![status::OK], false));
        assert_eq!(b.listeners[0].ctl.unaccepted(), 2);
    }

    #[test]
    fn a_connection_waits_for_room_in_the_pair_of_its_listener() {
        let (mut a, mut b) = (stack(A), stack(B));
        // The listener's pair is given a small buffer, as every pair has
        // on a system whose socket buffers are small. It then holds fewer
        // connections than the backlog.
        let (ours, theirs) = sys::socketpair(libc::SOCK_SEQPACKET).unwrap();
        let small: libc::c_int = 4096;
        unsafe { libc::setsockopt(ours.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const small).cast(), 4) };
        b.listen(ours, 7, 32);
        let listener = UnixDatagram::from(theirs);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let mut rubies: Vec<UnixStream> = (0..20).map(|_| connect(&mut a, B, 7)).collect();
        settle(&mut a, &mut b);
        assert!(rubies.iter_mut().all(|ruby| read(ruby) == (vec![status::OK], false)), "each handshake is over");
        let waiting = |b: &Stack| b.conns.iter().filter(|c| matches!(c.phase, Phase::Listening { .. })).count();
        let sent = b.listeners[0].ctl.unaccepted();
        assert!(sent > 0 && sent < 20, "the pair took {sent} of the 20");
        assert_eq!(waiting(&b), 20 - sent, "and the others wait, with none of them reset");
        // Ruby takes the connections one by one. Each makes room for one
        // that waits.
        for taken in 1..=20 {
            let _ruby = accept(&listener);
            settle(&mut a, &mut b);
            assert_eq!(waiting(&b), (20 - sent).saturating_sub(taken));
        }
        assert!(b.listeners[0].ctl.unaccepted() == 0 && a.conns.len() == 20);
    }

    #[test]
    fn handshakes_that_their_peer_resets_leave_the_backlog() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 2);
        // As many SYNs as the backlog arrive in one burst.
        let rubies: Vec<UnixStream> = (0..2).map(|_| connect(&mut a, B, 7)).collect();
        a.turn();
        while let Some(packet) = a.transmit() {
            b.receive(packet);
        }
        b.turn();
        let answers = std::iter::from_fn(|| b.transmit()).filter(|packet| !is_reset(packet)).count();
        assert_eq!(answers, 2, "each SYN is answered");
        // The answers are lost. Ruby gives both attempts up, and A resets
        // them.
        drop(rubies);
        settle(&mut a, &mut b);
        // The next SYN finds room, and is not dropped.
        let mut ruby = connect(&mut a, B, 7);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::OK], false));
    }

    #[test]
    fn a_handshake_that_its_peer_leaves_is_given_up() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 1);
        let _ruby = connect(&mut a, B, 7);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert!(!is_reset(&b.transmit().unwrap()), "the SYN is answered");
        // The answer is lost, and A sends no more.
        age(&mut b, SYN_WAIT - Duration::from_secs(1));
        b.turn();
        assert!(std::iter::from_fn(|| b.transmit()).all(|packet| !is_reset(&packet)) && b.conns.len() == 1);
        age(&mut b, Duration::from_secs(1));
        b.turn();
        assert!(std::iter::from_fn(|| b.transmit()).any(|packet| is_reset(&packet)));
        assert!(b.conns.is_empty(), "and its place in the backlog is free");
    }

    #[test]
    fn a_closed_listener_resets_a_handshake_that_it_began() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 4);
        let _ruby = connect(&mut a, B, 7);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert!(!is_reset(&b.transmit().unwrap()), "the SYN is answered");
        drop(listener);
        b.turn();
        assert!(is_reset(&b.transmit().unwrap()));
        assert!(b.conns.is_empty() && b.listeners.is_empty());
        // A SYN now finds nothing listening.
        let mut ruby = connect(&mut a, B, 7);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby).0, [status::REFUSED]);
    }

    #[test]
    fn bytes_cross_each_way_and_each_way_ends_alone() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.write_all(b"ping").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"ping".to_vec(), true));
        // The other way is still open.
        server.write_all(b"pong").unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut client), (b"pong".to_vec(), false));
        server.shutdown(Shutdown::Write).unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut client), (vec![], true));
        // The socket that owed the last ACK has sent it, and is gone.
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    #[test]
    fn a_reader_that_stops_holds_the_writer_and_loses_nothing() {
        const END: usize = 4 << 20;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        let mut at = 0;
        loop {
            let before = at;
            at = write_from(&mut client, at, END);
            settle(&mut a, &mut b);
            if at == before {
                break;
            }
        }
        // Nobody reads, so the two pairs and the two sockets are full.
        assert!((SEND_BUF + RECV_BUF..END).contains(&at), "the writer waits after {at} bytes");
        let mut got = Vec::new();
        for _ in 0..1000 {
            at = write_from(&mut client, at, END);
            settle(&mut a, &mut b);
            got.extend(read(&mut server).0);
            if got.len() == END {
                break;
            }
        }
        assert_eq!(got.len(), END);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    /// Returns how many bytes the socket of a stack's one connection holds
    /// for Ruby.
    fn held(stack: &Stack) -> usize {
        stack.sockets.get::<Socket>(stack.conns[0].handle).recv_queue()
    }

    /// Changes the 16-bit word at a place in the TCP header of an IPv4
    /// packet, and corrects the checksum as RFC 1624 has it.
    fn set_word(packet: &mut [u8], at: usize, change: impl Fn(u16) -> u16) {
        let t = &mut packet[20..];
        let old = u16::from_be_bytes([t[at], t[at + 1]]);
        let new = change(old);
        let mut sum = u32::from(!u16::from_be_bytes([t[16], t[17]])) + u32::from(!old) + u32::from(new);
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        t[at..at + 2].copy_from_slice(&new.to_be_bytes());
        t[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    fn put_fin(packet: &mut [u8]) {
        set_word(packet, 12, |flags| flags | 0x01);
    }

    fn set_window(packet: &mut [u8], window: u16) {
        set_word(packet, 14, |_| window);
    }

    /// Gives A what B has to send. Linux puts its FIN on the last segment
    /// of data that it has still to send when a program closes its end.
    /// This stack has smoltcp send its FIN apart, so the FIN is put on
    /// B's segments here. A segment of one byte is left as it is, because
    /// it may be a probe of A's window.
    fn give_with_a_fin(b: &mut Stack, a: &mut Stack) {
        while let Some(mut packet) = b.transmit() {
            // The headers of IP and of TCP are 40 bytes.
            if packet.len() > 41 {
                put_fin(&mut packet);
            }
            a.receive(packet);
        }
    }

    /// Returns what Ruby reads from A as far as the end of the stream,
    /// with a FIN on the segments of B that have data.
    fn read_to_a_fin(a: &mut Stack, b: &mut Stack, ruby: &mut UnixStream) -> Vec<u8> {
        let mut got = Vec::new();
        for _ in 0..100 {
            give_with_a_fin(b, a);
            a.turn();
            while let Some(packet) = a.transmit() {
                b.receive(packet);
            }
            b.turn();
            let (bytes, end) = read(ruby);
            got.extend(bytes);
            if end {
                return got;
            }
            std::thread::sleep(Duration::from_millis(12));
        }
        panic!("Ruby read {} bytes and no end of the stream", got.len());
    }

    #[test]
    fn a_stream_that_ends_where_the_window_ends_is_read_whole() {
        // The client's socket has this much room when the server writes
        // the last of its stream, which is two writes. The window has a
        // scale, and the number in a header counts 8 bytes. So the window
        // is all of the room before the first write, which is a multiple
        // of 8 bytes. It is less than the room for the second, which is
        // an odd number of bytes.
        const ROOM: usize = 4096;
        const LAST: usize = 1001;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The client reads nothing. Its pair fills, and then its socket
        // begins to.
        let mut at = 0;
        while held(&a) == 0 {
            at = write_from(&mut server, at, at + 16384);
            settle(&mut a, &mut b);
        }
        // The stream ends where the socket is full.
        let end = at - held(&a) + RECV_BUF;
        while at < end - ROOM {
            at = write_from(&mut server, at, end - ROOM);
            settle(&mut a, &mut b);
        }
        assert_eq!(held(&a), RECV_BUF - ROOM);
        // Both writes leave B before A has answered the first.
        at = write_from(&mut server, at, end - LAST);
        b.turn();
        while let Some(packet) = b.transmit() {
            a.receive(packet);
        }
        assert_eq!(write_from(&mut server, at, end), end);
        b.turn();
        // A acknowledges the first write at once, as it is more than a
        // segment. The window that it tells of ends a byte short of the
        // second write, which B has sent as far as the end that it was
        // given before. smoltcp as its project has it drops the last byte
        // of the stream there, and takes the FIN. The copy takes a
        // segment as far as any end that it gave.
        a.turn();
        // The second write is all that B has left to send, and A takes the
        // whole of it.
        give_with_a_fin(&mut b, &mut a);
        a.turn();
        assert_eq!(held(&a), RECV_BUF);
        let got = read_to_a_fin(&mut a, &mut b, &mut client);
        assert_eq!(got.len(), end);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    #[test]
    fn a_fin_is_not_taken_with_a_segment_that_the_window_cut() {
        // The client's socket has room for this much of the last write.
        const ROOM: usize = 500;
        const LAST: usize = 1001;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The client reads nothing. Its pair fills, and then its socket
        // does, but for the room.
        let mut at = 0;
        while held(&a) == 0 {
            at = write_from(&mut server, at, at + 16384);
            settle(&mut a, &mut b);
        }
        let end = at - held(&a) + RECV_BUF - ROOM + LAST;
        while at < end - LAST {
            at = write_from(&mut server, at, end - LAST);
            settle(&mut a, &mut b);
        }
        assert_eq!(held(&a), RECV_BUF - ROOM);
        // A segment from A tells B of more room than A has on record, as a
        // keep-alive may when Ruby has read a little since the last ACK.
        client.write_all(b"x").unwrap();
        a.turn();
        let mut packet = a.transmit().unwrap();
        set_window(&mut packet, 2 * LAST as u16);
        b.receive(packet);
        b.turn();
        // So B sends the whole of the last write, and A takes the part of
        // it that there is room for.
        assert_eq!(write_from(&mut server, at, end), end);
        b.turn();
        give_with_a_fin(&mut b, &mut a);
        a.turn();
        assert_eq!(held(&a), RECV_BUF);
        // B sends the rest again when Ruby has read.
        let got = read_to_a_fin(&mut a, &mut b, &mut client);
        assert_eq!(got.len(), end);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    #[test]
    fn a_fin_that_comes_with_bytes_again_is_taken() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        server.write_all(b"abc").unwrap();
        b.turn();
        let mut bytes = b.transmit().unwrap();
        a.receive(bytes.clone());
        a.turn();
        assert_eq!(read(&mut client), (b"abc".to_vec(), false));
        // A's ACK is lost, and the server closes. Linux can then send the
        // bytes again with its FIN on them. smoltcp as its project has it
        // judges that segment by its bytes, which A has, and does not
        // take the FIN. The copy takes it.
        while a.transmit().is_some() {}
        put_fin(&mut bytes);
        a.receive(bytes);
        a.turn();
        assert_eq!(read(&mut client), (vec![], true));
    }

    #[test]
    fn a_peer_that_has_filled_a_shut_window_is_still_heard() {
        // The server fills the client's socket with the two writes of the
        // test above, and the client reads nothing.
        const ROOM: usize = 4096;
        const LAST: usize = 1001;
        let (mut a, mut b) = (stack(A), stack(B));
        let (_client, mut server) = connected(&mut a, &mut b);
        let mut at = 0;
        while held(&a) == 0 {
            at = write_from(&mut server, at, at + 16384);
            settle(&mut a, &mut b);
        }
        let end = at - held(&a) + RECV_BUF;
        while at < end - ROOM {
            at = write_from(&mut server, at, end - ROOM);
            settle(&mut a, &mut b);
        }
        at = write_from(&mut server, at, end - LAST);
        b.turn();
        while let Some(packet) = b.transmit() {
            a.receive(packet);
        }
        assert_eq!(write_from(&mut server, at, end), end);
        b.turn();
        a.turn();
        // `top` is the sequence number after the last byte that B sends.
        let mut top = 0;
        while let Some(packet) = b.transmit() {
            let seq = u32::from_be_bytes(packet[24..28].try_into().unwrap());
            top = seq.wrapping_add(packet.len() as u32 - 40);
            a.receive(packet);
        }
        a.turn();
        // A's timers run 150 times as fast: its timeout is two seconds,
        // and it asks B to answer every half second.
        let s = a.sockets.get_mut::<tcp::Socket>(a.conns[0].handle);
        s.set_timeout(s.timeout().map(|timeout| timeout / 150));
        let interval = s.keep_alive().map(|interval| interval / 150);
        s.set_keep_alive(None);
        s.set_keep_alive(interval);
        // B answers with an ACK that has no data. Linux numbers such an
        // ACK from the last byte that it has sent, and B's ACK is given
        // that number here. smoltcp as its project has it has dropped
        // that byte, so the number is past the end of A's window, and A
        // does not count the answer. The copy has taken the byte.
        let begun = a.clock;
        while a.clock - begun < Duration::from_secs(4) {
            a.turn();
            while let Some(packet) = a.transmit() {
                assert!(!is_reset(&packet), "A resets a peer that answers");
                b.receive(packet);
            }
            b.turn();
            while let Some(mut packet) = b.transmit() {
                if packet.len() == 40 {
                    set_word(&mut packet, 4, |_| (top >> 16) as u16);
                    set_word(&mut packet, 6, |_| top as u16);
                }
                a.receive(packet);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(a.sockets.get::<Socket>(a.conns[0].handle).state(), tcp::State::Established);
    }

    /// Returns how many of the bytes that a stack's one connection took
    /// from Ruby the peer has not acknowledged.
    fn unacknowledged(stack: &Stack) -> usize {
        stack.sockets.get::<Socket>(stack.conns[0].handle).send_queue()
    }

    /// Carries packets, and puts both clocks on by a quarter of a second
    /// at a time, until each peer has acknowledged everything. A
    /// retransmission timer first runs out after a fifth of a second. A
    /// stack that takes no ACK of its peer sends the same segment again
    /// for five minutes, and then resets the connection.
    fn until_acknowledged(a: &mut Stack, b: &mut Stack) {
        for _ in 0..40 {
            settle(a, b);
            if unacknowledged(a) == 0 && unacknowledged(b) == 0 {
                return;
            }
            age(a, Duration::from_millis(250));
            age(b, Duration::from_millis(250));
        }
        panic!("A has {} bytes that B has not acknowledged, and B has {}", unacknowledged(a), unacknowledged(b));
    }

    /// Has Ruby read a stream as far as `end`, and checks each byte.
    fn read_whole(a: &mut Stack, b: &mut Stack, ruby: &mut UnixStream, end: usize) {
        let mut got = Vec::new();
        for _ in 0..1000 {
            got.extend(read(ruby).0);
            if got.len() >= end {
                break;
            }
            settle(a, b);
        }
        assert_eq!(got.len(), end);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    #[test]
    fn flights_whose_acks_are_lost_both_ways_are_acknowledged() {
        const LEN: usize = 8192;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        assert_eq!(write_from(&mut client, 0, LEN), LEN);
        assert_eq!(write_from(&mut server, 0, LEN), LEN);
        a.turn();
        b.turn();
        // The first flight of each is more than one segment. Each takes
        // the flight of the other, and the ACKs of both flights are lost.
        let from_a: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
        let from_b: Vec<Vec<u8>> = std::iter::from_fn(|| b.transmit()).collect();
        assert!(from_a.len() > 1 && from_b.len() > 1);
        from_a.into_iter().for_each(|packet| b.receive(packet));
        from_b.into_iter().for_each(|packet| a.receive(packet));
        a.turn();
        b.turn();
        while a.transmit().is_some() || b.transmit().is_some() {}
        // When its timer runs out, each sends the first segment of its
        // flight again. It sends no more, because its congestion window is
        // one segment after a loss. The peer has that segment, and answers
        // with an ACK. smoltcp as its project has it counts its own second
        // segment as not sent, and numbers the ACK from where that segment
        // begins. The other end has taken that segment and takes no ACK
        // that is numbered below it, so neither learns what the other has.
        // The copy numbers an ACK from the highest sequence number that
        // it has sent.
        until_acknowledged(&mut a, &mut b);
        read_whole(&mut a, &mut b, &mut server, LEN);
        read_whole(&mut a, &mut b, &mut client, LEN);
    }

    #[test]
    fn a_fast_retransmission_has_no_bytes_that_were_not_sent() {
        // B's socket has room for this much. It is less than a segment, and
        // a multiple of the 8 bytes that the window counts in.
        const ROOM: usize = 1000;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The server reads nothing. Its pair fills, and then its socket.
        let mut at = 0;
        while held(&b) == 0 {
            at = write_from(&mut client, at, at + 16384);
            settle(&mut a, &mut b);
        }
        let end = at - held(&b) + RECV_BUF;
        while at < end - ROOM {
            at = write_from(&mut client, at, end - ROOM);
            settle(&mut a, &mut b);
        }
        assert_eq!(held(&b), RECV_BUF - ROOM);
        // Four writes of 250 bytes leave as a segment each, and the first
        // segment is lost.
        for write in 0..4 {
            at = write_from(&mut client, at, at + 250);
            a.turn();
            let segment = a.transmit().unwrap();
            assert_eq!(segment.len(), 40 + 250);
            if write > 0 {
                b.receive(segment);
            }
        }
        // The client writes more, which B's window has no room for.
        write_from(&mut client, at, at + 2000);
        a.turn();
        assert!(a.transmit().is_none());
        // B answers each of the three segments with a duplicate ACK, and A
        // sends again at the third.
        b.turn();
        let acks: Vec<Vec<u8>> = std::iter::from_fn(|| b.transmit()).collect();
        assert_eq!(acks.len(), 3);
        acks.into_iter().for_each(|packet| a.receive(packet));
        a.turn();
        // smoltcp as its project has it sends a whole segment from the
        // first byte that is not acknowledged. That is the 1000 bytes that
        // were sent, and 380 more that were not and that B has no window
        // for. It counts those as sent, and numbers its ACKs from after
        // them. B's socket is full then, and takes an ACK at no number but
        // the one that it waits for, so nothing that B sends is
        // acknowledged. The copy sends again what was sent.
        let again = a.transmit().unwrap();
        assert_eq!(again.len(), 40 + ROOM);
        b.receive(again);
        settle(&mut a, &mut b);
        assert_eq!(held(&b), RECV_BUF);
        // What the server writes is acknowledged, and the client reads it.
        const LEN: usize = 5000;
        assert_eq!(write_from(&mut server, 0, LEN), LEN);
        for _ in 0..8 {
            settle(&mut a, &mut b);
            if unacknowledged(&b) == 0 {
                break;
            }
            age(&mut a, Duration::from_millis(250));
            age(&mut b, Duration::from_millis(250));
        }
        assert_eq!(unacknowledged(&b), 0);
        read_whole(&mut a, &mut b, &mut client, LEN);
    }

    /// Returns the sequence number of an IPv4 packet of TCP, and the
    /// number that it acknowledges.
    fn numbers(packet: &[u8]) -> (u32, u32) {
        let word = |at: usize| u32::from_be_bytes(packet[at..at + 4].try_into().unwrap());
        (word(24), word(28))
    }

    #[test]
    fn a_segment_that_would_make_a_fifth_range_is_dropped_unanswered() {
        // B's socket has room for the whole stream, so the server need
        // not read before the end.
        const LEN: usize = 65536;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        assert_eq!(write_from(&mut client, 0, LEN), LEN);
        // A's congestion window grows with each ACK, and B sends an ACK
        // in each turn that takes a segment. So B takes each segment in a
        // turn of its own, until A sends ten segments in one flight.
        let mut flight = Vec::new();
        for _ in 0..20 {
            a.turn();
            flight = std::iter::from_fn(|| a.transmit()).collect();
            if flight.len() >= 10 {
                break;
            }
            for packet in flight.drain(..) {
                b.receive(packet);
                b.turn();
                while let Some(ack) = b.transmit() {
                    a.receive(ack);
                }
            }
        }
        assert!(flight.len() >= 10, "A sends ten segments in one flight");
        let first = numbers(&flight[0]).0;
        // B is given segments 1, 3, 5 and 7 of the flight, and not those
        // between them, so its socket holds four ranges of bytes that
        // came out of order. It answers each segment at once with an ACK
        // of the bytes before segment 0, which is a duplicate ACK.
        let mut answers = Vec::new();
        let mut give = |b: &mut Stack, segment: &[u8]| {
            b.receive(segment.to_vec());
            b.turn();
            let sent: Vec<Vec<u8>> = std::iter::from_fn(|| b.transmit()).collect();
            answers.extend(sent.iter().cloned());
            sent.iter().map(|packet| numbers(packet).1).collect::<Vec<u32>>()
        };
        for i in [1, 3, 5, 7] {
            assert_eq!(give(&mut b, &flight[i]), [first], "segment {i}");
        }
        // Segment 9 would make a fifth range. The socket drops its bytes,
        // and sends nothing.
        assert_eq!(give(&mut b, &flight[9]), [], "segment 9");
        // Segment 8 adds to the fourth range, which is taken.
        assert_eq!(give(&mut b, &flight[8]), [first], "segment 8");
        // When the holes are filled, B has the bytes as far as segment 9,
        // which it dropped.
        for i in [0, 2, 4] {
            give(&mut b, &flight[i]);
        }
        assert_eq!(give(&mut b, &flight[6]), [numbers(&flight[9]).0], "segment 6");
        // A sends segment 9 again, with the rest of its flight, and no
        // byte of the stream is lost.
        answers.into_iter().for_each(|packet| a.receive(packet));
        until_acknowledged(&mut a, &mut b);
        read_whole(&mut a, &mut b, &mut server, LEN);
    }

    /// Has each end write, and neither read, until each socket lacks
    /// `room` bytes to be full. Returns where the client's stream and the
    /// server's end if each fills the socket that takes it.
    fn fill_but_for(
        a: &mut Stack,
        b: &mut Stack,
        client: &mut UnixStream,
        server: &mut UnixStream,
        room: usize,
    ) -> (usize, usize) {
        // Each pair fills first, and then each socket begins to.
        let (mut at_c, mut at_s) = (0, 0);
        while held(a) == 0 || held(b) == 0 {
            if held(b) == 0 {
                at_c = write_from(client, at_c, at_c + 16384);
            }
            if held(a) == 0 {
                at_s = write_from(server, at_s, at_s + 16384);
            }
            settle(a, b);
        }
        let (end_c, end_s) = (at_c - held(b) + RECV_BUF, at_s - held(a) + RECV_BUF);
        while at_c < end_c - room || at_s < end_s - room {
            at_c = write_from(client, at_c, end_c - room);
            at_s = write_from(server, at_s, end_s - room);
            settle(a, b);
        }
        assert_eq!((held(a), held(b)), (RECV_BUF - room, RECV_BUF - room));
        (end_c, end_s)
    }

    #[test]
    fn peers_that_fill_each_window_take_each_other_s_acks() {
        // The last flight of each is three segments, and fills the socket
        // of the other. The window counts 8 bytes. The flight is a
        // multiple of 8 bytes, so all of it leaves.
        const FLIGHT: usize = 4128;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        let (end_c, end_s) = fill_but_for(&mut a, &mut b, &mut client, &mut server, FLIGHT);
        assert_eq!(write_from(&mut client, end_c - FLIGHT, end_c), end_c);
        assert_eq!(write_from(&mut server, end_s - FLIGHT, end_s), end_s);
        a.turn();
        b.turn();
        // The last segment of each flight is lost.
        let mut from_a: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
        let mut from_b: Vec<Vec<u8>> = std::iter::from_fn(|| b.transmit()).collect();
        assert_eq!((from_a.len(), from_b.len()), (3, 3));
        from_a.pop();
        from_b.pop();
        from_a.into_iter().for_each(|packet| b.receive(packet));
        from_b.into_iter().for_each(|packet| a.receive(packet));
        // Each has sent as far as the window of the other goes, and has
        // no data to put an ACK on. So its ACK has the number of the end
        // of that window. The other lacks a segment, so its window is not
        // shut. smoltcp as its project has it takes an ACK at the end of a
        // window only if the window is shut. So neither learns that the
        // other has two of the three segments, and each sends the first
        // of them again for ever. The copy takes an ACK at the end of any
        // window.
        until_acknowledged(&mut a, &mut b);
        assert_eq!((held(&a), held(&b)), (RECV_BUF, RECV_BUF));
        read_whole(&mut a, &mut b, &mut server, end_c);
        read_whole(&mut a, &mut b, &mut client, end_s);
    }

    #[test]
    fn window_probes_that_cross_are_acknowledged() {
        // Each socket has room for this much when the last write of the
        // other end leaves, which is three whole segments. The window
        // counts 8 bytes, so each socket tells of 4 bytes less, and the
        // other end keeps the last 4 bytes of its stream.
        const ROOM: usize = 4140;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        let (end_c, end_s) = fill_but_for(&mut a, &mut b, &mut client, &mut server, ROOM);
        assert_eq!(write_from(&mut client, end_c - ROOM, end_c), end_c);
        assert_eq!(write_from(&mut server, end_s - ROOM, end_s), end_s);
        settle(&mut a, &mut b);
        assert_eq!((unacknowledged(&a), unacknowledged(&b)), (4, 4));
        assert_eq!((held(&a), held(&b)), (RECV_BUF - 4, RECV_BUF - 4));
        // Each window is shut, so each end probes it with a byte, and the
        // two probes cross.
        age(&mut a, Duration::from_secs(1));
        age(&mut b, Duration::from_secs(1));
        a.turn();
        b.turn();
        let (probe_a, probe_b) = (a.transmit().unwrap(), b.transmit().unwrap());
        // The headers of IP and of TCP are 40 bytes.
        assert_eq!((probe_a.len(), probe_b.len()), (41, 41));
        b.receive(probe_a);
        a.receive(probe_b);
        // Each socket takes the byte, because it has the room, and the
        // byte is inside a window that it told of before. Neither end
        // counts its probe as sent, so each numbers its ACK one below
        // what the other now waits for. smoltcp as its project has it
        // answers such a segment, as it answers a keep-alive, and uses
        // nothing in it. So neither learns that its byte was taken, and
        // each sends the same byte again for ever. The copy processes
        // such a segment if the segment acknowledges something new.
        until_acknowledged(&mut a, &mut b);
        assert_eq!((held(&a), held(&b)), (RECV_BUF, RECV_BUF));
        read_whole(&mut a, &mut b, &mut server, end_c);
        read_whole(&mut a, &mut b, &mut client, end_s);
    }

    #[test]
    fn bytes_past_a_window_that_its_unit_shut_are_acknowledged() {
        // Each socket lacks this much to be full. It is a multiple of the
        // 8 bytes that the window counts in, so each end knows of all of it.
        const ROOM: usize = 1000;
        // The last write of each end is fewer bytes than the window counts in.
        const LAST: usize = 3;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        let (end_c, end_s) = fill_but_for(&mut a, &mut b, &mut client, &mut server, ROOM);
        // Each end writes twice, and each write leaves as a segment.
        assert_eq!(write_from(&mut client, end_c - ROOM, end_c - LAST), end_c - LAST);
        assert_eq!(write_from(&mut server, end_s - ROOM, end_s - LAST), end_s - LAST);
        a.turn();
        b.turn();
        let (first_a, first_b) = (a.transmit().unwrap(), b.transmit().unwrap());
        assert_eq!(write_from(&mut client, end_c - LAST, end_c), end_c);
        assert_eq!(write_from(&mut server, end_s - LAST, end_s), end_s);
        a.turn();
        b.turn();
        let (last_a, last_b) = (a.transmit().unwrap(), b.transmit().unwrap());
        assert_eq!((last_a.len(), last_b.len()), (40 + LAST, 40 + LAST));
        // Each socket takes the first segment, and has room for 3 bytes
        // then. That is less than the window counts in, so its ACK tells
        // of a window that is shut.
        b.receive(first_a);
        a.receive(first_b);
        a.turn();
        b.turn();
        let (ack_a, ack_b) = (a.transmit().unwrap(), b.transmit().unwrap());
        assert_eq!((&ack_a[34..36], &ack_b[34..36]), (&[0, 0][..], &[0, 0][..]));
        // Each socket takes the last segment all the same, because it told
        // of a window with those 3 bytes before. Its ACK of them is lost.
        b.receive(last_a);
        a.receive(last_b);
        a.turn();
        b.turn();
        assert_eq!((held(&a), held(&b)), (RECV_BUF, RECV_BUF));
        while a.transmit().is_some() || b.transmit().is_some() {}
        // Each end learns that the other has all but 3 bytes, and that its
        // window is shut.
        b.receive(ack_a);
        a.receive(ack_b);
        a.turn();
        b.turn();
        assert_eq!((unacknowledged(&a), unacknowledged(&b)), (LAST, LAST));
        // When its timer runs out, each end sends nothing again, because
        // the window is shut, and probes the window with a byte. The other
        // has that byte, and answers with an ACK. Were the ACK numbered
        // from the byte of the probe, which is where smoltcp as its project
        // has it numbers an ACK after a timeout, the other end would not
        // take it: it has taken 3 bytes from there on, and takes no ACK
        // that is numbered below them by more than one. Neither would
        // learn what the other has. The copy numbers the ACK from the
        // highest sequence number that it has sent, unless that is beyond
        // the window by as much as the window counts in.
        until_acknowledged(&mut a, &mut b);
        read_whole(&mut a, &mut b, &mut server, end_c);
        read_whole(&mut a, &mut b, &mut client, end_s);
    }

    #[test]
    fn an_end_whose_last_byte_probed_a_shut_window_hears_its_peer() {
        // When the client writes for the last time, the socket that takes
        // its bytes has room for this much, which is three whole segments.
        // The window counts 8 bytes, so the socket tells of 4 bytes less,
        // and the client keeps the last 4 bytes of its stream.
        const ROOM: usize = 4140;
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, _server) = connected(&mut a, &mut b);
        let mut at = 0;
        while held(&b) == 0 {
            at = write_from(&mut client, at, at + 16384);
            settle(&mut a, &mut b);
        }
        let end = at - held(&b) + RECV_BUF;
        while at < end - ROOM {
            at = write_from(&mut client, at, end - ROOM);
            settle(&mut a, &mut b);
        }
        assert_eq!(held(&b), RECV_BUF - ROOM);
        assert_eq!(write_from(&mut client, at, end), end);
        settle(&mut a, &mut b);
        assert_eq!((unacknowledged(&a), held(&b)), (4, RECV_BUF - 4));
        // The window is shut, so the client's socket probes it with a byte
        // at a time. The server's socket has the room and takes each byte.
        until_acknowledged(&mut a, &mut b);
        assert_eq!(held(&b), RECV_BUF);
        // The server reads nothing, so its window stays shut, and neither
        // end has anything to send for longer than the timeout of a
        // socket. smoltcp as its project has it leaves the timer of the
        // probe running when the last byte is acknowledged. The client's
        // socket then sends probes that have no byte, and no keep-alive.
        // A socket does not answer such a probe. So the client's socket
        // hears nothing for the time of its timeout, and resets a peer
        // that is there. The copy stops the timer, and the socket asks
        // its peer to answer as any quiet socket does.
        for _ in 0..TCP_TIMEOUT.as_secs() / 30 + 2 {
            age(&mut a, Duration::from_secs(30));
            age(&mut b, Duration::from_secs(30));
            settle(&mut a, &mut b);
        }
        assert_eq!((a.conns.len(), b.conns.len()), (1, 1));
        let state = |stack: &Stack| stack.sockets.get::<Socket>(stack.conns[0].handle).state();
        assert_eq!((state(&a), state(&b)), (tcp::State::Established, tcp::State::Established));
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

    /// Makes a segment of data for the connection of an IPv4 packet that
    /// has no data. The segment has the packet's addresses, ports, ACK
    /// and window, and a sequence number and bytes of its own.
    fn data_like(packet: &[u8], seq: u32, data: &[u8]) -> Vec<u8> {
        let mut p = [&packet[..40], data].concat();
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        // The flags are ACK and PSH.
        p[33] = 0x18;
        p[10..12].fill(0);
        let sum = checksum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p[36..38].fill(0);
        // TCP sums the addresses, its protocol number and the length of
        // the segment before the segment.
        let sum = checksum(&[&p[12..20], &[0, 6][..], &(len - 20).to_be_bytes()[..], &p[20..]].concat());
        p[36..38].copy_from_slice(&sum.to_be_bytes());
        p
    }

    #[test]
    fn data_after_the_end_of_a_stream_is_not_read() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        server.write_all(b"abc").unwrap();
        settle(&mut a, &mut b);
        server.shutdown(Shutdown::Write).unwrap();
        b.turn();
        let fin = b.transmit().unwrap();
        a.receive(fin.clone());
        a.turn();
        assert_eq!(read(&mut client), (b"abc".to_vec(), true));
        // A peer that keeps to TCP sends nothing after its FIN. smoltcp
        // takes what a peer sends there all the same, and its socket
        // holds the bytes for the program. Ruby has read the end of the
        // stream, and is given no more.
        let seq = u32::from_be_bytes(fin[24..28].try_into().unwrap());
        a.receive(data_like(&fin, seq.wrapping_add(1), b"after"));
        a.turn();
        assert_eq!(held(&a), 5);
        assert_eq!(read(&mut client), (vec![], true));
        // The socket holds bytes that Ruby has not read, so the connection
        // ends with a reset when Ruby closes its end.
        while a.transmit().is_some() {}
        drop(client);
        a.turn();
        assert!(is_reset(&a.transmit().unwrap()));
        assert!(a.conns.is_empty());
    }

    #[test]
    fn an_end_closed_with_bytes_unread_resets_the_connection() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (client, mut server) = connected(&mut a, &mut b);
        server.write_all(b"unread").unwrap();
        settle(&mut a, &mut b);
        drop(client);
        settle(&mut a, &mut b);
        // A reset reads as the end of the stream, and a write fails.
        assert_eq!(read(&mut server), (vec![], true));
        assert!(server.write(b"more").is_err());
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    #[test]
    fn a_write_fails_once_the_peer_has_reset() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The server reads nothing, so its pair fills, and then its socket.
        let (mut at, mut before) = (0, usize::MAX);
        while at != before {
            before = at;
            at = write_from(&mut client, at, 1 << 20);
            settle(&mut a, &mut b);
        }
        a.sockets.get_mut::<tcp::Socket>(a.conns[0].handle).abort();
        settle(&mut a, &mut b);
        assert!(b.conns.len() == 1 && held(&b) > 0, "B has bytes that the server can still read");
        assert_eq!(server.write(b"more").unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        let mut got = Vec::new();
        loop {
            let (bytes, ended) = read(&mut server);
            got.extend(bytes);
            if ended {
                break;
            }
            settle(&mut a, &mut b);
        }
        assert!(!got.is_empty() && got.iter().enumerate().all(|(i, b)| *b == byte(i)));
        settle(&mut a, &mut b);
        assert!(b.conns.is_empty());
    }

    #[test]
    fn an_end_closed_with_bytes_unread_resets_though_its_pair_is_not_read() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The server reads nothing. So A's socket fills, and A reads the
        // client's pair no more.
        let (mut at, mut before) = (0, usize::MAX);
        while at != before {
            before = at;
            at = write_from(&mut client, at, 1 << 20);
            settle(&mut a, &mut b);
        }
        server.write_all(b"unread").unwrap();
        settle(&mut a, &mut b);
        drop(client);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty(), "A finds the bytes unread without a read of the pair");
        assert_eq!(server.write(b"more").unwrap_err().kind(), std::io::ErrorKind::BrokenPipe, "and B was reset");
    }

    #[test]
    fn an_end_closed_with_nothing_unread_delivers_what_it_wrote() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.write_all(b"last words").unwrap();
        drop(client);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"last words".to_vec(), true));
        // B has acknowledged the FIN, and has yet to end its stream.
        assert!(a.conns.len() == 1 && b.conns.len() == 1);
        drop(server);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    /// Puts a stack's clock on, which makes its connections that much
    /// older.
    fn age(stack: &mut Stack, by: Duration) {
        stack.clock += by;
    }

    #[test]
    fn a_closed_end_waits_a_while_for_the_peer_to_end_its_stream() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (client, mut server) = connected(&mut a, &mut b);
        drop(client);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (vec![], true));
        age(&mut a, FIN_WAIT - Duration::from_secs(1));
        settle(&mut a, &mut b);
        assert!(a.conns.len() == 1 && b.conns.len() == 1, "the peer still has its time");
        age(&mut a, Duration::from_secs(1));
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty(), "and then it is reset");
        assert!(server.write(b"too late").is_err());
    }

    #[test]
    fn a_closed_end_is_reset_by_what_the_peer_sends_then() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (client, mut server) = connected(&mut a, &mut b);
        drop(client);
        settle(&mut a, &mut b);
        server.write_all(b"is anyone there?").unwrap();
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    /// Has one end write, while the other reads nothing, until `full`
    /// says that the socket which takes the stream is full. The end then
    /// writes `rest` bytes more, which the stack of the writer has still
    /// to send. Returns how many bytes the end wrote. How many of them
    /// are still to send does not rest on how much a pair of the system
    /// holds.
    fn write_past(
        a: &mut Stack,
        b: &mut Stack,
        writer: &mut UnixStream,
        full: impl Fn(&Stack, &Stack) -> bool,
        rest: usize,
    ) -> usize {
        let mut at = 0;
        while !full(a, b) {
            at = write_from(writer, at, at + 16384);
            settle(a, b);
        }
        let end = at + rest;
        while at < end {
            at = write_from(writer, at, end);
            settle(a, b);
        }
        end
    }

    #[test]
    fn a_closed_end_is_not_kept_for_a_peer_that_takes_nothing() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The server reads nothing, so its window shuts with part of this
        // still to send.
        let end = write_past(&mut a, &mut b, &mut client, |_, b| held(b) == RECV_BUF, 100 << 10);
        drop(client);
        settle(&mut a, &mut b);
        age(&mut a, TCP_TIMEOUT - Duration::from_secs(1));
        settle(&mut a, &mut b);
        assert_eq!(a.conns.len(), 1, "the orphan still has its time");
        age(&mut a, Duration::from_secs(1));
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty());
        // The server can still read what reached it, and then the end. That
        // is what its pair holds, and what its socket holds after the
        // reset.
        let in_socket = held(&b);
        let (in_pair, _) = read(&mut server);
        let mut got = in_pair.len();
        for _ in 0..100 {
            settle(&mut a, &mut b);
            let (bytes, end) = read(&mut server);
            got += bytes.len();
            if end {
                break;
            }
        }
        assert!(in_socket > 0 && got == in_pair.len() + in_socket && got < end, "{got} bytes arrived");
        assert!(b.conns.is_empty());
    }

    #[test]
    fn the_peer_has_its_time_from_when_it_has_taken_everything() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The server reads nothing yet, so part of this is still to send
        // when Ruby closes its end.
        let end = write_past(&mut a, &mut b, &mut client, |_, b| held(b) == RECV_BUF, 100 << 10);
        drop(client);
        settle(&mut a, &mut b);
        // The rest takes longer to deliver than the peer is given.
        age(&mut a, FIN_WAIT + Duration::from_secs(1));
        let mut got = 0;
        for _ in 0..200 {
            let (bytes, end) = read(&mut server);
            got += bytes.len();
            settle(&mut a, &mut b);
            if end {
                break;
            }
        }
        assert_eq!(got, end);
        assert!(a.conns.len() == 1 && b.conns.len() == 1, "the peer has its time from now");
        age(&mut a, FIN_WAIT);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    #[test]
    fn a_syn_that_arrives_twice_makes_one_connection() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 4);
        // An earlier connection holds the first place among B's sockets.
        let earlier = connect(&mut a, B, 7);
        settle(&mut a, &mut b);
        let mut ruby = connect(&mut a, B, 7);
        a.turn();
        let syn = a.transmit().unwrap();
        b.receive(syn.clone());
        b.turn();
        let answer = b.transmit().unwrap();
        // The earlier connection ends, and its place is free. A socket
        // made now would stand before the one that the SYN got, and
        // smoltcp would give it the second copy.
        drop(earlier);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert_eq!(b.conns.len(), 1);
        b.receive(syn);
        b.turn();
        assert!(b.conns.len() == 1 && b.transmit().is_none(), "the second copy is passed over");
        a.receive(answer);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::OK], false));
        assert!(b.conns.len() == 1 && matches!(b.conns[0].phase, Phase::Open(_)));
    }

    #[test]
    fn a_handshake_that_its_peer_resets_leaves_no_socket() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 4);
        let ruby = connect(&mut a, B, 7);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert!(!is_reset(&b.transmit().unwrap()), "the SYN is answered");
        // The answer is lost, and Ruby gives the attempt up.
        drop(ruby);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
    }

    #[test]
    fn a_syn_that_smoltcp_gives_to_no_socket_leaves_none_listening() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 4);
        // The SYN is to the port that B listens on, at an address that B
        // does not have.
        let _ruby = connect(&mut a, "10.9.0.3", 7);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert!(b.conns.is_empty() && b.transmit().is_none());
    }

    #[test]
    fn a_socket_whose_handshake_was_reset_takes_no_other_syn() {
        let (mut a, mut b) = (stack(A), stack(B));
        let _listener = listen(&mut b, 7, 4);
        // B answers two SYNs, and neither answer has arrived.
        let first = connect(&mut a, B, 7);
        a.turn();
        b.receive(a.transmit().unwrap());
        b.turn();
        assert!(!is_reset(&b.transmit().unwrap()), "the first SYN is answered");
        let mut ruby = connect(&mut a, B, 7);
        a.turn();
        let syn = a.transmit().unwrap();
        b.receive(syn.clone());
        b.turn();
        let answer = b.transmit().unwrap();
        // Ruby gives the first attempt up, and A resets it. smoltcp has
        // B's first socket listen again. It stands before the second, and
        // would take a second copy of the second SYN. The reset and the
        // copy arrive together.
        drop(first);
        a.turn();
        let reset = a.transmit().unwrap();
        assert!(is_reset(&reset));
        b.receive(reset);
        b.receive(syn);
        b.turn();
        assert!(b.conns.len() == 1 && b.transmit().is_none(), "the second copy is passed over");
        a.receive(answer);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut ruby), (vec![status::OK], false));
        assert!(b.conns.len() == 1 && matches!(b.conns[0].phase, Phase::Open(_)));
    }

    #[test]
    fn a_quiet_connection_stays_open_until_its_peer_is_gone() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // The timers of the two sockets are made to run 150 times as fast,
        // which gives them a timeout of two seconds.
        for stack in [&mut a, &mut b] {
            let s = stack.sockets.get_mut::<tcp::Socket>(stack.conns[0].handle);
            s.set_timeout(s.timeout().map(|timeout| timeout / 150));
            // An interval takes effect at once only when none was set.
            let interval = s.keep_alive().map(|interval| interval / 150);
            s.set_keep_alive(None);
            s.set_keep_alive(interval);
        }
        // The waits go by A's clock, which a stop of this process does not
        // use up.
        let quiet = a.clock;
        while a.clock - quiet < Duration::from_secs(3) {
            settle(&mut a, &mut b);
        }
        client.write_all(b"still here").unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"still here".to_vec(), false));
        // B is gone, and nothing answers what A sends.
        let gone = a.clock;
        while a.clock - gone < Duration::from_secs(3) {
            a.turn();
            while a.transmit().is_some() {}
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(read(&mut client), (vec![], true));
        assert!(a.conns.is_empty());
    }

    #[test]
    fn a_thread_that_stood_still_finds_its_connections_open() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // A's thread finds the system's clock twice the timeout further
        // on, and its own clock goes on by one step.
        let before = a.clock;
        a.time_at(Instant::now() + 2 * TCP_TIMEOUT);
        a.read_at = Instant::now();
        assert_eq!(a.clock, before + STEP);
        settle(&mut a, &mut b);
        client.write_all(b"still here").unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"still here".to_vec(), false));
    }

    /// smoltcp clears a socket ten seconds after both sides have ended
    /// their streams. This test waits for that, so it runs only when
    /// asked for, as "rake slow" asks.
    #[test]
    #[ignore]
    fn what_ruby_has_not_read_outlasts_time_wait() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // Ruby ends its writing. The peer answers with more than the pair
        // holds, so the socket holds the rest, and ends too.
        client.shutdown(Shutdown::Write).unwrap();
        let mut at = 0;
        while held(&a) == 0 {
            at = write_from(&mut server, at, at + 16384);
            settle(&mut a, &mut b);
        }
        drop(server);
        let ended = a.clock;
        while a.clock - ended < Duration::from_secs(11) {
            settle(&mut a, &mut b);
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut got = Vec::new();
        loop {
            let (bytes, end) = read(&mut client);
            got.extend(bytes);
            if end {
                break;
            }
            settle(&mut a, &mut b);
        }
        assert_eq!(got.len(), at);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    #[test]
    fn a_connection_whose_two_streams_have_ended_is_not_reset() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (client, mut server) = connected(&mut a, &mut b);
        // Ruby ends its writing, and B acknowledges the FIN. B answers with
        // more than the pair holds, so the socket holds the rest, and B
        // then ends its stream.
        client.shutdown(Shutdown::Write).unwrap();
        let mut at = 0;
        while held(&a) == 0 {
            at = write_from(&mut server, at, at + 16384);
            settle(&mut a, &mut b);
        }
        drop(server);
        settle(&mut a, &mut b);
        let s = a.sockets.get::<Socket>(a.conns[0].handle);
        assert_eq!(s.state(), tcp::State::TimeWait);
        // Ruby leaves the bytes unread. The connection ends, and sends no
        // reset, as a TCP socket of Linux sends none then.
        drop(client);
        a.turn();
        while let Some(packet) = a.transmit() {
            assert!(!is_reset(&packet), "A resets a connection whose two streams have ended");
        }
        assert!(a.conns.is_empty());
    }

    #[test]
    fn a_fin_waits_for_a_peer_that_ended_first_to_take_the_data() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.shutdown(Shutdown::Write).unwrap();
        // The answer is more than the client holds unread, so its window
        // shuts with part of the answer still to send.
        let end = write_past(&mut a, &mut b, &mut server, |a, _| held(a) == RECV_BUF, 100 << 10);
        drop(server);
        settle(&mut a, &mut b);
        let s = b.sockets.get::<Socket>(b.conns[0].handle);
        assert!(s.state() == tcp::State::CloseWait && s.send_queue() > 0, "{} with {}", s.state(), s.send_queue());
        let mut got = Vec::new();
        for _ in 0..100 {
            let (bytes, end) = read(&mut client);
            got.extend(bytes);
            if end {
                break;
            }
            settle(&mut a, &mut b);
        }
        assert_eq!(got.len(), end);
        assert!(got.iter().enumerate().all(|(at, got)| *got == byte(at)));
    }

    // The test waits for smoltcp to probe a window, which takes seconds.
    // It runs when the tests that were passed over are asked for, as
    // "rake slow" asks.
    #[test]
    #[ignore]
    fn a_fin_does_not_ride_on_the_probe_of_a_shut_window() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        // What B sends says that its window is shut, though B takes what
        // it is sent, as a peer may that takes the byte of a probe.
        let shuttle = |a: &mut Stack, b: &mut Stack| {
            a.turn();
            b.turn();
            while let Some(packet) = a.transmit() {
                b.receive(packet);
            }
            while let Some(mut packet) = b.transmit() {
                set_window(&mut packet, 0);
                a.receive(packet);
            }
        };
        server.write_all(b"x").unwrap();
        for _ in 0..10 {
            shuttle(&mut a, &mut b);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(read(&mut client).0, b"x");
        client.write_all(b"ab").unwrap();
        drop(client);
        let state = |a: &Stack| a.sockets.get::<Socket>(a.conns[0].handle).state();
        let begun = Instant::now();
        while state(&a) != tcp::State::FinWait2 {
            assert!(begun.elapsed() < Duration::from_secs(20), "the socket is in {}", state(&a));
            shuttle(&mut a, &mut b);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(read(&mut server), (b"ab".to_vec(), true));
        // Were the timer of the probe still set, smoltcp would now send an
        // ACK at every round, and a turn would send as many as it has
        // rounds.
        std::thread::sleep(Duration::from_millis(1500));
        while a.transmit().is_some() {}
        a.turn();
        assert!(std::iter::from_fn(|| a.transmit()).count() < 2);
    }

    #[test]
    fn a_stack_that_is_closing_sends_what_was_written() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.write_all(b"written, and not closed").unwrap();
        a.orphan();
        assert!(!a.finished());
        assert!(client.write_all(b"too late").is_err(), "the pair takes no more from Ruby");
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"written, and not closed".to_vec(), true));
        assert_eq!(read(&mut client), (vec![], true), "Ruby reads the end of its stream");
        // B has not ended its stream, and A resets it, for nothing will be
        // left to wait for it. B took the first reset, and the second is
        // for a path that loses one.
        assert!(!a.finished() && b.conns.is_empty());
        assert_eq!(resets(&mut a), []);
        age(&mut a, RESET_GAP);
        assert_eq!(resets(&mut a).len(), 1);
        assert!(a.finished());
    }

    #[test]
    fn a_stack_that_is_closing_resets_what_does_not_end() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, _server) = connected(&mut a, &mut b);
        let _connecting = connect(&mut a, B, 8);
        client.write_all(b"never acknowledged").unwrap();
        a.orphan();
        // B is gone, and nothing that A sends is answered.
        a.turn();
        let sent: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
        assert_eq!(sent.iter().filter(|packet| is_reset(packet)).count(), 1, "the attempt is given up");
        assert!(!a.finished());
        // The attempt took the first slot of the resets of the close, and
        // the connection begins its resets in the second.
        assert!(a.abort().is_some(), "B has not acknowledged all that A sent");
        a.poll();
        assert!(a.transmit().is_none());
        age(&mut a, RESET_GAP / RESET_SLOTS);
        a.poll();
        assert!(is_reset(&a.transmit().unwrap()));
    }

    /// Returns the sequence number of a TCP segment in an IPv4 packet.
    fn seq(packet: &[u8]) -> u32 {
        u32::from_be_bytes(packet[24..28].try_into().unwrap())
    }

    /// Has a stack turn, and returns the sequence number of each reset
    /// that it sent. It sends nothing else.
    fn resets(stack: &mut Stack) -> Vec<u32> {
        stack.turn();
        std::iter::from_fn(|| stack.transmit())
            .map(|packet| {
                assert!(is_reset(&packet), "the stack sends what is no reset");
                seq(&packet)
            })
            .collect()
    }

    // B loses the last bytes that A sends, and A's tunnel closes with no
    // linger. Linux takes a reset only at the number that it expects next
    // (RFC 5961), which is SND.UNA if it lost those bytes, and SND.NXT if
    // it has them. So A resets at each, from SND.NXT, and sends each twice.
    // The resets leave RESET_GAP apart, and the connection goes with the
    // last.
    #[test]
    fn a_close_resets_at_snd_una_and_snd_nxt_twice() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, _server) = connected(&mut a, &mut b);
        client.write_all(b"lost").unwrap();
        a.turn();
        let lost = a.transmit().expect("the bytes");
        assert!(a.transmit().is_none());
        a.orphan();
        a.abort();
        let (una, nxt) = (seq(&lost), seq(&lost) + 4);
        assert_eq!(resets(&mut a), [nxt]);
        assert_eq!(resets(&mut a), [], "the next waits");
        for want in [una, nxt, una] {
            assert!(!a.finished());
            age(&mut a, RESET_GAP);
            assert_eq!(resets(&mut a), [want]);
        }
        assert!(a.finished());
        age(&mut a, RESET_GAP);
        assert_eq!(resets(&mut a), []);
    }

    // A connection that B has acknowledged all of is reset at SND.NXT
    // alone, and still twice, for a reset that the path loses.
    #[test]
    fn a_close_resets_twice_where_all_is_acknowledged() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, _server) = connected(&mut a, &mut b);
        client.write_all(b"acknowledged").unwrap();
        settle(&mut a, &mut b);
        a.orphan();
        a.abort();
        let first = resets(&mut a);
        assert_eq!(first.len(), 1);
        age(&mut a, RESET_GAP);
        assert_eq!(resets(&mut a), first);
        assert!(a.finished());
    }

    // A close of many connections does not send all their resets at once.
    // The connections begin their resets in turn at the slots of a gap, a
    // millisecond apart, and each sends the others in its slot of the gaps
    // that follow. So each millisecond sends the resets of a tenth of the
    // connections, and all have left within four gaps. The stack's clock
    // is held to the times that the test gives, but for what a turn takes.
    #[test]
    fn a_close_spreads_the_resets_of_its_connections_over_a_gap() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 32);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let mut clients: Vec<UnixStream> = (0..20).map(|_| connect(&mut a, B, 7)).collect();
        settle(&mut a, &mut b);
        for client in &mut clients {
            assert_eq!(read(client), (vec![status::OK], false));
            client.write_all(b"lost").unwrap();
        }
        a.turn();
        assert_eq!(std::iter::from_fn(|| a.transmit()).count(), 20, "the bytes of each");
        a.orphan();
        let begun = a.clock;
        let slot = RESET_GAP / RESET_SLOTS;
        let turn = |a: &mut Stack, at: Duration| {
            a.clock = begun + at;
            a.read_at = Instant::now() + Duration::from_secs(60);
            resets(a).len()
        };
        assert!(a.abort().is_some());
        assert_eq!(turn(&mut a, Duration::ZERO), 2, "the first slot sends the first resets of two");
        let mut sent = 2;
        for at in 0..4 * RESET_SLOTS + 2 {
            // A reset that a turn sent a moment late may leave a slot late
            // in the gap after.
            let round = turn(&mut a, slot * at + slot / 2);
            assert!(round <= 4, "{round} resets leave at once at {at} ms");
            sent += round;
        }
        assert_eq!(sent, 80, "two numbers twice for each");
        assert!(a.finished());
    }

    // The tunnel serves on after the resets of a close for twice the
    // longest round trip of the connections that it reset, and for no less
    // than HOLD_LEAST and no more than HOLD_MOST. A connection with no
    // round trip measured counts as one of HOLD_MOST. There is no hold
    // when each peer had all that it was sent.
    #[test]
    fn the_hold_after_a_close_is_twice_the_longest_round_trip_within_bounds() {
        let ms = Duration::from_millis;
        let hold = |made: &[(bool, Option<u64>)]| {
            let mut book = Resets::default();
            for &(unacked, rtt) in made {
                book.count(unacked, rtt.map(ms));
            }
            book.hold()
        };
        assert_eq!(hold(&[]), None);
        assert_eq!(hold(&[(false, Some(400)), (false, None)]), None);
        assert_eq!(hold(&[(true, Some(1))]), Some(HOLD_LEAST));
        assert_eq!(hold(&[(true, Some(40)), (false, Some(90))]), Some(ms(180)));
        assert_eq!(hold(&[(false, None), (true, Some(30))]), Some(ms(60)));
        assert_eq!(hold(&[(true, Some(300))]), Some(HOLD_MOST));
        assert_eq!(hold(&[(true, Some(10)), (true, None)]), Some(HOLD_MOST));
    }

    // Once the resets of a close have left, the stack answers what a peer
    // sends as smoltcp answers a segment that no socket takes: with a reset
    // numbered from the segment's ACK. A peer that floods the hold gets one
    // reset for each segment at the most, and none larger than the
    // segment. A reset is not answered, a listener that the close shut
    // stays shut, and what the peer sends sets no timer, which would keep
    // the tunnel past its hold.
    #[test]
    fn a_peer_that_floods_the_hold_gets_one_small_reset_for_each_segment() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut a, 9, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let (mut client, _server) = connected(&mut a, &mut b);
        client.write_all(b"lost").unwrap();
        a.turn();
        let (nxt, rcv) = numbers(&a.transmit().expect("the bytes"));
        let port = a.conns[0].local_port.expect("the port of the connection");
        a.orphan();
        assert!(a.abort().is_some(), "B lost what A sent");
        while !a.finished() {
            resets(&mut a);
            age(&mut a, RESET_GAP);
        }
        assert_eq!(resets(&mut a), []);
        let (ack, syn, rst, psh, fin) = (0x10, 0x02, 0x04, 0x08, 0x01);
        let data = [7u8; 1000];
        for i in 0..1000u32 {
            let (to, number, acked, flags, bytes): (u16, u32, u32, u8, &[u8]) = match i % 6 {
                0 => (port, rcv + i, nxt, ack, &[]),
                1 => (port, rcv, nxt + 4 + i, ack | psh, &data),
                2 => (port, rcv + i, nxt, ack | fin, &[]),
                3 => (9, i, 0, syn, &[]),
                4 => (port, rcv + i, 0, psh, &data[..100]),
                _ => (port, rcv + i, nxt, rst | ack, &[]),
            };
            let sent = forged((B, 7), (A, to), number, acked, flags, bytes);
            a.receive(sent.clone());
            a.turn();
            let replies: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
            assert!(replies.len() <= 1, "{} replies to one segment", replies.len());
            if flags & rst != 0 {
                assert!(replies.is_empty(), "a reset is not answered");
            } else {
                let reply = replies.first().expect("each other segment is answered");
                assert!(is_reset(reply) && reply.len() <= sent.len());
                if flags & ack != 0 {
                    assert_eq!(seq(reply), acked, "the reset is numbered from the segment's ACK");
                }
            }
            assert!(a.finished() && a.listeners.is_empty() && a.poll_delay().is_none());
        }
    }

    #[test]
    fn a_connection_that_ends_sends_its_last_ack_in_the_same_turn() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.shutdown(Shutdown::Write).unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (vec![], true));
        server.write_all(b"bye").unwrap();
        drop(server);
        b.turn();
        b.turn();
        // A peer such as Linux may put its FIN on its last segment of
        // data. This stack has smoltcp send its FIN apart, so the FIN is
        // put on B's segment here.
        let mut last = b.transmit().unwrap();
        put_fin(&mut last);
        a.receive(last);
        a.turn();
        let ack = a.transmit().expect("the ACK of the peer's FIN");
        assert!(!is_reset(&ack) && a.transmit().is_none());
        assert!(a.finished(), "and the connection's socket is gone");
        assert_eq!(read(&mut client), (b"bye".to_vec(), true));
    }

    #[test]
    fn a_fin_that_comes_again_finds_no_socket_and_is_reset() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.shutdown(Shutdown::Write).unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (vec![], true));
        drop(server);
        b.turn();
        let fin = b.transmit().expect("B's FIN");
        a.receive(fin.clone());
        a.turn();
        // A's socket has sent its last ACK and is gone. The ACK is lost,
        // and B sends its FIN again.
        assert!(a.transmit().is_some_and(|ack| !is_reset(&ack)) && a.finished());
        a.receive(fin);
        a.turn();
        let answer = a.transmit().expect("an answer to the FIN");
        assert!(is_reset(&answer));
        // To B the reset ends the connection, as the ACK would have.
        b.receive(answer);
        b.turn();
        assert!(b.conns.is_empty());
        assert_eq!(read(&mut client), (vec![], true));
    }

    /// Has the next call of sys::watch in this thread fail.
    fn refuse_the_next_watch() {
        sys::REFUSED_WATCHES.with(|left| left.set(1));
    }

    /// Says whether the epoll set gives each connection and each listener
    /// cause now. The pass over every connection is held off.
    fn heard(a: &mut Stack) -> (Vec<bool>, Vec<bool>) {
        a.checked = a.clock;
        a.stir();
        (a.conns.iter().map(|c| c.cause).collect(), a.listeners.iter().map(|l| l.cause).collect())
    }

    // The set refuses to watch the pair of A's connection. The stack
    // records no watch, and asks the set again on the connection's next
    // pass, which the handshake gives it. From then on the set reports
    // what Ruby writes, and the bytes do not wait for the pass over every
    // connection.
    #[test]
    fn a_pair_that_the_epoll_set_refused_is_watched_from_the_next_pass() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        refuse_the_next_watch();
        let mut client = connect(&mut a, B, 7);
        a.turn();
        assert_eq!(a.conns[0].watched, None, "the set refused the pair");
        settle(&mut a, &mut b);
        assert_eq!(read(&mut client), (vec![status::OK], false));
        let mut server = accept(&listener);
        settle(&mut a, &mut b);
        client.write_all(b"from Ruby").unwrap();
        assert_eq!(heard(&mut a), (vec![true], vec![]));
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"from Ruby".to_vec(), false));
    }

    // The set refuses to watch the pair of a listener. The listener's
    // next pass asks the set again, and the set then reports that Ruby
    // closed the listener.
    #[test]
    fn a_listener_that_the_epoll_set_refused_is_watched_from_its_next_pass() {
        let mut a = stack(A);
        let first = listen(&mut a, 7, 4);
        refuse_the_next_watch();
        let refused = listen(&mut a, 8, 4);
        assert_eq!([message(&first), message(&refused)], [Some(vec![status::OK]), Some(vec![status::OK])]);
        assert_eq!(a.listeners.iter().map(|l| l.watched).collect::<Vec<_>>(), [true, false]);
        age(&mut a, CHECK);
        a.turn();
        drop((first, refused));
        assert_eq!(heard(&mut a), (vec![], vec![true, true]));
    }

    #[test]
    fn a_connection_has_cause_for_a_pass_when_something_happens_to_it() {
        let (mut a, mut b) = (stack(A), stack(B));
        let listener = listen(&mut b, 7, 4);
        assert_eq!(message(&listener), Some(vec![status::OK]));
        let mut clients = [connect(&mut a, B, 7), connect(&mut a, B, 7)];
        settle(&mut a, &mut b);
        let mut servers = [accept(&listener), accept(&listener)];
        settle(&mut a, &mut b);
        let cause = |stack: &Stack| stack.conns.iter().map(|c| c.cause).collect::<Vec<_>>();
        assert_eq!(cause(&a), [false, false], "a turn leaves every connection at rest");
        // Ruby writes to the second connection, and the epoll set reports
        // that pair.
        clients[1].write_all(b"from Ruby").unwrap();
        a.stir();
        assert_eq!(cause(&a), [false, true]);
        settle(&mut a, &mut b);
        // A packet arrives for the first.
        servers[0].write_all(b"from the peer").unwrap();
        b.turn();
        a.receive(b.transmit().unwrap());
        a.ingress();
        assert_eq!(cause(&a), [true, false]);
        settle(&mut a, &mut b);
        assert_eq!(read(&mut clients[0]).0.len(), 1 + b"from the peer".len());
        // Four times a second the loop looks at every connection.
        age(&mut a, CHECK);
        a.stir();
        assert_eq!(cause(&a), [true, true]);
    }

    #[test]
    fn a_dead_connection_stays_until_its_socket_owes_nothing() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (client, mut server) = connected(&mut a, &mut b);
        server.write_all(b"unread").unwrap();
        settle(&mut a, &mut b);
        // The client leaves bytes unread, and the pass resets the peer
        // for them. Until the sockets have sent, the socket owes the
        // reset.
        drop(client);
        a.pump();
        a.sweep();
        assert!(matches!(a.conns[..], [Conn { phase: Phase::Dead, .. }]) && a.transmit().is_none());
        a.poll();
        a.sweep();
        assert!(a.conns.is_empty() && is_reset(&a.transmit().unwrap()));
    }

    #[test]
    fn a_connection_that_ends_goes_though_another_has_more_to_send() {
        // B's link takes packets of 88 bytes, which is less than the
        // parser allows. So B asks for segments of 48 bytes, the smallest
        // that smoltcp agrees to. A turn has a socket send EGRESS_ROUNDS
        // packets at the most, and B's window takes more segments than
        // that.
        let (mut a, mut b) = (stack(A), Stack::new(&Config { mtu: 88, ..cfg(B) }, false, sys::epoll().unwrap()));
        let (mut bulk, mut sink) = connected(&mut a, &mut b);
        // A's congestion window grows by a segment for each ACK, and B
        // acknowledges once in a turn. So B takes each segment in a turn
        // of its own, until A may send as much as B's window takes.
        let mut at = 0;
        loop {
            at = write_from(&mut bulk, at, 1 << 16);
            a.turn();
            let sent: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
            if sent.is_empty() {
                break;
            }
            for packet in sent {
                b.receive(packet);
                b.turn();
                read(&mut sink);
                while let Some(ack) = b.transmit() {
                    a.receive(ack);
                }
            }
        }
        let (other, mut server) = connected(&mut a, &mut b);
        server.write_all(b"unread").unwrap();
        settle(&mut a, &mut b);
        // The second connection ends in a turn that leaves segments of
        // the first unsent.
        write_from(&mut bulk, at, at + (1 << 16));
        drop(other);
        a.turn();
        let sent: Vec<Vec<u8>> = std::iter::from_fn(|| a.transmit()).collect();
        assert!(sent.len() > EGRESS_ROUNDS && a.poll_delay() == Some(Duration::ZERO), "the turn left segments unsent");
        assert_eq!(sent.iter().filter(|packet| is_reset(packet)).count(), 1, "and it sent the reset");
        assert_eq!(a.conns.len(), 1, "so the socket that owed the reset is gone");
    }

    #[test]
    fn an_end_that_stops_reading_may_still_write() {
        let (mut a, mut b) = (stack(A), stack(B));
        let (mut client, mut server) = connected(&mut a, &mut b);
        client.shutdown(Shutdown::Read).unwrap();
        server.write_all(b"unheard").unwrap();
        settle(&mut a, &mut b);
        client.write_all(b"still talking").unwrap();
        settle(&mut a, &mut b);
        assert_eq!(read(&mut server), (b"still talking".to_vec(), false));
        assert!(
            matches!(&a.conns[..], [Conn { phase: Phase::Open(open), .. }] if open.pair.deaf()) && b.conns.len() == 1
        );
        assert_eq!(held(&a), b"unheard".len(), "the socket keeps what the pair refused");
        // The end leaves bytes that it did not take, and the peer is told.
        drop(client);
        settle(&mut a, &mut b);
        assert!(a.conns.is_empty() && b.conns.is_empty());
        assert!(server.write_all(b"anyone?").is_err(), "the peer was reset");
    }

    // The model "listen" says what the stack does with the SYNs to a
    // port, and this test holds the stack to it. `rake conform` has TLC
    // write each step that the model has from each state that it reaches,
    // and the states that the step may lead to. The test plays the peers
    // and Ruby against a stack that listens. It begins with the stack as
    // it is made, and from each state that it brings the stack to, it has
    // each step happen that the model has there: a SYN arrives, to an
    // address of the stack or to another, a reset or the ACK of a
    // handshake arrives, a handshake is SYN_WAIT old, Ruby takes a
    // connection or closes the listener, or the loop turns. A turn may
    // take several steps of the model, which are those of the loop. The
    // state that the stack is then in must be one that the model allows.
    // In the end the stack must have been in each state that TLC reached.

    /// A state of the model "listen", as a line of TLC's file has it or as
    /// the test reads it of a stack.
    #[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
    struct Listen {
        open: bool,
        queued: usize,
        answers: usize,
        unaccepted: usize,
        listening: usize,
        shaking: Vec<usize>,
        made: Vec<usize>,
        reset: usize,
        given: Vec<usize>,
        refused: Vec<bool>,
    }

    /// Reads the state under `side` of a line of TLC's file.
    fn listen_state(f: &HashMap<String, String>, side: &str, peers: usize) -> Listen {
        let text = |name: &str| f[&format!("{side}.{name}")].clone();
        let count = |name: &str| text(name).parse::<usize>().unwrap();
        let each = |name: &str| (1..=peers).map(|p| count(&format!("{name}.p{p}"))).collect();
        Listen {
            open: text("c.open") == "TRUE",
            queued: count("c.queued"),
            answers: count("c.answers"),
            unaccepted: count("c.unaccepted"),
            listening: count("listening"),
            shaking: each("shaking"),
            made: each("made"),
            reset: count("reset"),
            given: each("given"),
            refused: (1..=peers).map(|p| text(&format!("refused.p{p}")) == "TRUE").collect(),
        }
    }

    /// What the test has happen to the stack.
    #[derive(Clone, Copy, Debug)]
    enum Event {
        /// A SYN of the peer arrives, at an address of the stack or at
        /// another.
        Syn(usize, bool),
        Rst(usize),
        Ack(usize),
        /// The handshake of the peer is SYN_WAIT old, and the loop turns.
        Age(usize),
        Turn,
        Accept,
        Close,
    }

    /// The sequence number of each SYN of a peer.
    fn isn(p: usize) -> u32 {
        (p as u32 + 1) * 1_000_000
    }

    /// Makes an IPv4 packet with no data from a peer to port 7 of an
    /// address. Peer p sends from port 1001 + p of A.
    fn segment(p: usize, to: &str, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        forged((A, 1001 + p as u16), (to, 7), seq, ack, flags, &[])
    }

    /// Makes an IPv4 packet of TCP from one address and port to another,
    /// with the numbers, flags and data given.
    fn forged(from: (&str, u16), to: (&str, u16), seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let len = 40 + data.len() as u16;
        let mut packet = vec![0u8; 40];
        packet.extend(data);
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&from.0.parse::<Ipv4Addr>().unwrap().octets());
        packet[16..20].copy_from_slice(&to.0.parse::<Ipv4Addr>().unwrap().octets());
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet[20..22].copy_from_slice(&from.1.to_be_bytes());
        packet[22..24].copy_from_slice(&to.1.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let sum = checksum(&[&packet[12..20], &[0, 6][..], &(len - 20).to_be_bytes()[..], &packet[20..]].concat());
        packet[36..38].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    /// A stack that listens on port 7, with the peers and Ruby as the test
    /// plays them.
    struct Run {
        b: Stack,
        peers: usize,
        ruby: Option<UnixDatagram>,
        taken: Vec<UnixStream>,
        /// The stack answers each peer's SYN with this sequence number.
        answer: Vec<Option<u32>>,
        /// The peer of each connection that waits for the listener, and of
        /// each that the listener was sent, by its number.
        waits: HashMap<u64, usize>,
        given: HashMap<u64, usize>,
        /// How many connections Ruby was sent, and how many it took.
        sent: usize,
        took: usize,
        refused: Vec<bool>,
        /// The listener's count as it was when Ruby closed the listener.
        closed: Option<(usize, usize)>,
    }

    impl Run {
        fn new(peers: usize, backlog: usize) -> Run {
            let mut b = stack(B);
            // A handshake can be made SYN_WAIT old from the first.
            b.clock = SYN_WAIT * 2;
            b.checked = b.clock;
            let ruby = listen(&mut b, 7, backlog);
            assert_eq!(message(&ruby), Some(vec![status::OK]));
            Run {
                b,
                peers,
                ruby: Some(ruby),
                taken: Vec::new(),
                answer: vec![None; peers],
                waits: HashMap::new(),
                given: HashMap::new(),
                sent: 0,
                took: 0,
                refused: vec![false; peers],
                closed: None,
            }
        }

        fn packet(&mut self, packet: Vec<u8>) {
            self.b.receive(packet);
            self.b.ingress();
        }

        fn act(&mut self, e: Event) {
            match e {
                Event::Syn(p, good) => self.packet(segment(p, if good { B } else { "10.9.0.3" }, isn(p), 0, 0x02)),
                Event::Rst(p) => self.packet(segment(p, B, isn(p) + 1, 0, 0x04)),
                Event::Ack(p) => {
                    let answer = self.answer[p].expect("the stack answered the SYN");
                    self.packet(segment(p, B, isn(p) + 1, answer.wrapping_add(1), 0x10));
                }
                Event::Age(p) => {
                    let clock = self.b.clock;
                    for c in &mut self.b.conns {
                        if let (Phase::Listening { since, .. }, Some(&q)) = (&mut c.phase, self.waits.get(&c.id)) {
                            if q == p {
                                *since = clock - SYN_WAIT;
                            }
                        }
                    }
                    // The loop finds an old handshake when it looks at
                    // every connection, which it does each CHECK.
                    self.b.checked = clock - CHECK;
                    self.b.turn();
                }
                Event::Turn => self.b.turn(),
                Event::Accept => {
                    self.taken.push(accept(self.ruby.as_ref().unwrap()));
                    self.took += 1;
                }
                Event::Close => {
                    let l = &self.b.listeners[0];
                    self.closed = Some((l.ctl.unaccepted(), self.sent));
                    self.ruby = None;
                }
            }
            // The stack may have sent the answer to a SYN, or a reset.
            self.b.poll();
            while let Some(packet) = self.b.transmit() {
                let (_, to) = ends(&packet).unwrap();
                let p = (to.port() - 1001) as usize;
                let flags = packet[33];
                if flags & 0x12 == 0x12 {
                    self.answer[p] = Some(u32::from_be_bytes(packet[24..28].try_into().unwrap()));
                }
                if flags & 0x04 != 0 && matches!(e, Event::Syn(q, _) if q == p) {
                    self.refused[p] = true;
                }
            }
            // Which connections wait for the listener, and which it was
            // sent. A connection is open only once the listener's pair took
            // it.
            for c in &self.b.conns {
                let s = self.b.sockets.get::<Socket>(c.handle);
                match &c.phase {
                    Phase::Listening { .. } => {
                        if let Some(peer) = s.remote_endpoint() {
                            self.waits.insert(c.id, (peer.port - 1001) as usize);
                        }
                    }
                    Phase::Open(_) => {
                        if let Some(&p) = self.waits.get(&c.id) {
                            if self.given.insert(c.id, p).is_none() {
                                self.sent += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        /// Returns what the stack holds of each connection, which the model
        /// does not say all of: its phase, the state of its socket, and its
        /// peer. Their order does not matter, as no socket listens between
        /// two packets, and no two have the connection of one peer.
        fn inside(&self) -> Vec<(u8, String, Option<u16>)> {
            let phase = |phase: &Phase| match phase {
                Phase::Connecting { .. } => 0,
                Phase::Listening { .. } => 1,
                Phase::Open(_) => 2,
                Phase::Dead => 3,
            };
            let conns = self.b.conns.iter();
            conns
                .map(|c| {
                    let s = self.b.sockets.get::<Socket>(c.handle);
                    (phase(&c.phase), s.state().to_string(), self.waits.get(&c.id).map(|p| *p as u16))
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        }

        /// Returns the state of the model that the stack is in.
        fn state(&self) -> Listen {
            let n = self.peers;
            let mut l = Listen {
                shaking: vec![0; n],
                made: vec![0; n],
                given: vec![0; n],
                refused: self.refused.clone(),
                ..Listen::default()
            };
            // Once Ruby has closed the listener, the model keeps its count
            // as it was.
            let (unaccepted, sent) = match (self.closed, self.b.listeners.first()) {
                (Some(closed), _) => closed,
                (None, Some(listener)) => (listener.ctl.unaccepted(), self.sent),
                (None, None) => panic!("the stack has no listener, and Ruby has not closed it"),
            };
            l.open = self.ruby.is_some();
            l.unaccepted = unaccepted;
            l.queued = sent - self.took.min(sent);
            l.answers = self.took - (sent - unaccepted);
            for c in &self.b.conns {
                let s = self.b.sockets.get::<Socket>(c.handle);
                match &c.phase {
                    Phase::Listening { .. } if Sock::listens(s) => l.listening += 1,
                    Phase::Listening { .. } => match (s.state(), s.remote_endpoint()) {
                        (tcp::State::SynReceived, Some(peer)) => l.shaking[(peer.port - 1001) as usize] += 1,
                        (_, Some(peer)) => l.made[(peer.port - 1001) as usize] += 1,
                        // The peer reset it, and step has yet to see that.
                        (_, None) => l.reset += 1,
                    },
                    _ => {
                        // One that the peer has reset is the listener's no
                        // more.
                        if let (Some(&p), Some(_)) = (self.given.get(&c.id), s.remote_endpoint()) {
                            l.given[p] += 1;
                        }
                    }
                }
            }
            l
        }
    }

    /// The steps of the model from one state, by the name of the step and
    /// the peer, with the states that each may lead to.
    type Moves = HashMap<Listen, Vec<(String, Option<usize>, bool, Listen)>>;

    /// Returns each state that steps of these kinds lead to from a state,
    /// the state itself too. `peer` is a peer whose handshake may be given
    /// up as well.
    fn reached(moves: &Moves, from: &Listen, kinds: &[&str], peer: Option<usize>) -> HashSet<Listen> {
        let mut all = HashSet::from([from.clone()]);
        let mut next = vec![from.clone()];
        while let Some(at) = next.pop() {
            for (act, p, _, to) in moves.get(&at).into_iter().flatten() {
                let ok = kinds.contains(&act.as_str()) || (act == "givesup" && peer.is_some() && *p == peer);
                if ok && all.insert(to.clone()) {
                    next.push(to.clone());
                }
            }
        }
        all
    }

    #[test]
    fn a_listener_does_what_the_model_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_LISTEN_MOVES") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let mut runs: BTreeMap<(usize, usize, usize), Moves> = BTreeMap::new();
        for line in text.lines() {
            let f = fields(line);
            let size = |name: &str| f[name].parse::<usize>().unwrap();
            let (peers, backlog, holds) = (size("peers"), size("backlog"), size("holds"));
            let p = f["p"].strip_prefix('p').map(|n| n.parse::<usize>().unwrap() - 1);
            let step = (f["act"].clone(), p, f["good"] == "TRUE", listen_state(&f, "to", peers));
            runs.entry((peers, backlog, holds))
                .or_default()
                .entry(listen_state(&f, "from", peers))
                .or_default()
                .push(step);
        }
        let mut held = 0;
        for (&(peers, backlog, holds), moves) in &runs {
            // A pair of the kernel holds more connections than the
            // largest backlog, and none waits for room in it.
            let of = format!("{peers} peers, a backlog of {backlog} and a pair that holds {holds}");
            if holds < backlog {
                println!("{of}: left out, as a pair of the kernel holds more");
                continue;
            }
            let start = Run::new(peers, backlog).state();
            assert!(moves[&start].iter().any(|(act, ..)| act == "init"), "the stack begins otherwise: {start:?}");
            // The test goes on from each state of the stack that it comes
            // to, and the model may have one state for two of them.
            let first = Run::new(peers, backlog);
            let mut seen: HashMap<Listen, Vec<Event>> = HashMap::from([(start.clone(), Vec::new())]);
            let mut came = HashSet::from([(start.clone(), first.inside())]);
            let mut queue = VecDeque::from([Vec::new()]);
            let replay = |path: &[Event]| {
                let mut run = Run::new(peers, backlog);
                path.iter().for_each(|e| run.act(*e));
                run
            };
            let mut tried = 0;
            // The model may take the steps of a turn in another order than
            // the stack takes them. Where some order of the steps that the
            // model has for a turn passes through a state on the way to
            // where the turn of the stack ends, the test takes that state as
            // reached, though the stack need not have been in it.
            let mut inside = HashSet::new();
            while let Some(path) = queue.pop_front() {
                assert!(came.len() <= 200_000, "too many states of the stack, after {path:?}");
                let here = replay(&path).state();
                let steps = moves.get(&here).unwrap_or_else(|| panic!("TLC did not reach {here:?}, after {path:?}"));
                let has = |name: &str, p: Option<usize>| steps.iter().any(|(act, q, ..)| act == name && *q == p);
                let mut events = vec![Event::Turn];
                for p in 0..peers {
                    events.extend([Event::Syn(p, true), Event::Syn(p, false), Event::Rst(p)]);
                    if has("ack", Some(p)) {
                        events.push(Event::Ack(p));
                    }
                    if has("givesup", Some(p)) {
                        events.push(Event::Age(p));
                    }
                }
                if has("accept", None) {
                    events.push(Event::Accept);
                }
                if has("close", None) {
                    events.push(Event::Close);
                }
                for e in events {
                    let mut run = replay(&path);
                    run.act(e);
                    let there = run.state();
                    let loops = ["counts", "hand", "clears", "ends"];
                    let allowed = match e {
                        Event::Turn => reached(moves, &here, &loops, None),
                        Event::Age(p) => reached(moves, &here, &loops, Some(p)),
                        _ => {
                            let (name, p, good) = match e {
                                Event::Syn(p, good) => ("syn", Some(p), good),
                                Event::Rst(p) => ("rst", Some(p), false),
                                Event::Ack(p) => ("ack", Some(p), false),
                                Event::Accept => ("accept", None, false),
                                _ => ("close", None, false),
                            };
                            steps
                                .iter()
                                .filter(|(a, q, g, _)| a == name && *q == p && *g == good)
                                .map(|s| s.3.clone())
                                .collect()
                        }
                    };
                    tried += 1;
                    assert!(allowed.contains(&there), "after {path:?}, {e:?} leads from {here:?} to {there:?}");
                    if let Event::Turn | Event::Age(_) = e {
                        let peer = if let Event::Age(p) = e { Some(p) } else { None };
                        // A turn takes each step that the loop has: it
                        // counts Ruby's answers, hands Ruby what is made,
                        // removes what was reset, and gives up the
                        // handshake that is old.
                        let left = moves[&there].iter().find(|(act, p, ..)| {
                            ["counts", "hand", "clears"].contains(&act.as_str()) || (act == "givesup" && *p == peer)
                        });
                        assert!(left.is_none(), "after {path:?}, {e:?} leaves {there:?} with {left:?} to do");
                        for between in &allowed {
                            if reached(moves, between, &loops, peer).contains(&there) {
                                inside.insert(between.clone());
                            }
                        }
                    }
                    let mut longer = path.clone();
                    longer.push(e);
                    if came.insert((there.clone(), run.inside())) {
                        seen.entry(there).or_insert(longer.clone());
                        queue.push_back(longer);
                    }
                }
            }
            let missed: Vec<&Listen> =
                moves.keys().filter(|state| !seen.contains_key(*state) && !inside.contains(*state)).collect();
            println!(
                "{of}: {} states of the stack, {} of the model and {} inside a turn, {tried} steps, {} missed",
                came.len(),
                seen.len(),
                inside.iter().filter(|state| !seen.contains_key(*state)).count(),
                missed.len()
            );
            // The model lets a turn hand Ruby a connection before step
            // removes an older one that its peer reset, and lets Ruby take
            // a connection or close the listener between the two. pump
            // steps connections in the order they were made, so the stack
            // removes the older one first, and never comes to the states
            // that follow. In each of them a connection that its peer reset
            // is still there, and every peer has been given one.
            let missed: Vec<&Listen> =
                missed.into_iter().filter(|state| state.reset == 0 || state.given.contains(&0)).collect();
            assert!(missed.is_empty(), "the stack never came to {:?}", missed[0]);
            held += 1;
        }
        assert!(held > 0, "no configuration of the model was one that the test can make");
        // `rake conform` stops unless a test prints that it held the stack
        // to the file.
        println!("{} lines, held to {}", text.lines().count(), std::path::Path::new(&path).display());
    }

    // Each turn of the loop has every socket send what it owes, and then
    // removes each dead connection whose socket owes nothing. When the
    // linger is over, abort resets each connection that has not ended,
    // and the poll after it sends the resets. TLC writes what the model
    // conn says of each, in each state in which the loop may do it, as
    // lines of Stack. The test brings a socket of smoltcp to the state of
    // each such line, with a peer that is another stack, and then has
    // the stack act.

    /// A stack A with three connections, and its peer, a stack B that made
    /// them. The test brings the last of A's connections to a state. The
    /// first is open, and is reset where the stack acts. The second is
    /// dead, and its socket has sent its reset and owes nothing, so that
    /// each sweep removes it. So the stack is seen to act on each socket
    /// that it must act on, and not on one alone. Once the first two are
    /// open, A takes in packets and sends, but makes no pass, so its
    /// sockets stay as the test leaves them.
    struct Shaped {
        a: Stack,
        b: Stack,
        /// Ruby writes on this end of B's last connection, and shuts it.
        ruby: UnixStream,
        /// Ruby holds these ends of the first two connections, on B and on
        /// A.
        _others: [(UnixStream, UnixStream); 2],
        _listener: UnixDatagram,
        /// Holds what Sock::new takes out of a socket in TIME-WAIT, where
        /// the phase has no tail, so that what the test sees of the socket
        /// does not change it.
        spare: VecDeque<u8>,
    }

    impl Shaped {
        /// Brings A's last connection to a state of the module "sock", the
        /// one that a line of Stack has under `at`. Where A has queued its
        /// FIN and the FIN of the peer has come, `peer_first` has the peer
        /// end its stream before A does, which leaves A in LAST-ACK and not
        /// in CLOSING. A then sends its FIN with the ACK that it owes. Where
        /// the peer has also acknowledged A's FIN, `peer_first` leaves A in
        /// CLOSED and not in TIME-WAIT.
        fn new(f: &HashMap<String, String>, at: &str, peer_first: bool) -> Shaped {
            let text = |name: &str| f[&format!("{at}.{name}")].clone();
            let flag = |name: &str| text(name) == "TRUE";
            let count = |name: &str| text(name).parse::<usize>().unwrap();
            let mut t = Shaped::begin();
            if flag("pending") {
                if f["phase"] == "connecting" {
                    // A makes the connection, and its SYN is lost.
                    drop(connect(&mut t.a, B, 9));
                } else {
                    // B begins the handshake, and the answer of A is lost.
                    t.b.turn();
                    t.give_a();
                }
                t.send_a(false);
                return t;
            }
            t.handshake();
            let bytes: Vec<u8> = (0..4).map(byte).collect();
            if count("rx") > 0 {
                t.ruby.write_all(&bytes[..count("rx")]).unwrap();
                t.b.turn();
                t.give_a();
                t.send_a(true);
            }
            if count("tx") > 0 {
                // A sends bytes that B never takes.
                t.socket().send_slice(&bytes[..count("tx")]).unwrap();
                t.send_a(false);
            }
            let peer_fin = |t: &mut Shaped| {
                t.ruby.shutdown(Shutdown::Write).unwrap();
                t.b.turn();
                t.give_a();
            };
            let cut = Shaped::cuts(f, at);
            let peer_first = peer_first && Shaped::crosses(f, at);
            if peer_first {
                peer_fin(&mut t);
            }
            // A connection that is cut has no stream to end.
            if !cut {
                match text("up").as_str() {
                    // A's FIN is lost.
                    "ending" => {
                        t.socket().close();
                        if !peer_first {
                            t.send_a(false);
                        }
                    }
                    // B acknowledges A's FIN.
                    "ended" => {
                        t.socket().close();
                        t.send_a(true);
                        t.b.turn();
                        t.give_a();
                    }
                    _ => {}
                }
            }
            if flag("fin") && !peer_first {
                peer_fin(&mut t);
            }
            if cut {
                if flag("gone") && text("owed") == "none" {
                    // B resets the connection.
                    let handle = t.b.conns.last().unwrap().handle;
                    Sock::abort(t.b.sockets.get_mut::<Socket>(handle));
                    t.b.poll();
                    t.give_a();
                } else if text("owed") == "rsts" {
                    // A's tunnel closes, and A resets it.
                    let now = t.a.clock;
                    Sock::reset(t.socket(), now, &mut Resets::default());
                } else {
                    // A aborts it, or it times out, which leaves the socket
                    // as an abort does.
                    Sock::abort(t.socket());
                }
            }
            if text("owed") == "none" {
                t.send_a(false);
            }
            t
        }

        /// Says whether the test cuts the connection of a line's socket.
        /// An abort leaves a socket whose two streams have ended as it
        /// was, so one that is cut and owes an ACK was left so, and the
        /// test ends its streams.
        fn cuts(f: &HashMap<String, String>, at: &str) -> bool {
            f[&format!("{at}.cut")] == "TRUE" && f[&format!("{at}.owed")] != "ack"
        }

        /// Says whether the FINs of a line's socket may cross, as
        /// `peer_first` has them cross: the socket has queued its FIN and
        /// has taken the FIN of the peer, and the peer has not acknowledged
        /// the socket's FIN or the socket owes nothing.
        fn crosses(f: &HashMap<String, String>, at: &str) -> bool {
            let text = |name: &str| f[&format!("{at}.{name}")].as_str();
            text("fin") == "TRUE"
                && !Shaped::cuts(f, at)
                && (text("up") == "ending" || text("up") == "ended" && text("owed") == "none")
        }

        /// Makes the two stacks and two connections from B that are open on
        /// A, and has B begin another. A resets the second, which is then
        /// dead, and B takes the reset.
        fn begin() -> Shaped {
            let (mut a, mut b) = (stack(A), stack(B));
            let listener = listen(&mut a, 7, 4);
            assert_eq!(message(&listener), Some(vec![status::OK]));
            let theirs = [connect(&mut b, A, 7), connect(&mut b, A, 7)];
            settle(&mut a, &mut b);
            let _others = theirs.map(|mut theirs| {
                assert_eq!(read(&mut theirs), (vec![status::OK], false));
                (theirs, accept(&listener))
            });
            let spent = a.conns[1].handle;
            Sock::abort(a.sockets.get_mut::<Socket>(spent));
            a.conns[1].phase = Phase::Dead;
            a.poll();
            while let Some(packet) = a.transmit() {
                b.receive(packet);
            }
            let ruby = connect(&mut b, A, 7);
            Shaped { a, b, ruby, _others, _listener: listener, spare: VecDeque::new() }
        }

        /// Makes the handshake of a connection that B has begun.
        fn handshake(&mut self) {
            self.b.turn();
            self.give_a();
            self.send_a(true);
            self.b.turn();
            self.give_a();
        }

        /// Gives A what B has sent, and has A take it in.
        fn give_a(&mut self) {
            while let Some(packet) = self.b.transmit() {
                self.a.receive(packet);
            }
            self.a.ingress();
        }

        /// Has A send what it has to send, and gives it to B or loses it.
        fn send_a(&mut self, delivered: bool) {
            self.a.poll();
            while let Some(packet) = self.a.transmit() {
                if delivered {
                    self.b.receive(packet);
                }
            }
        }

        fn socket(&mut self) -> &mut Socket {
            let handle = self.a.conns.last().unwrap().handle;
            self.a.sockets.get_mut::<Socket>(handle)
        }

        /// Returns the socket of A's first connection, which is open.
        fn other(&mut self) -> &mut Socket {
            let handle = self.a.conns[0].handle;
            self.a.sockets.get_mut::<Socket>(handle)
        }

        /// Puts A's last connection in a phase that the model names.
        fn plant(&mut self, name: &str) {
            let (ours, _) = sys::socketpair(libc::SOCK_STREAM).unwrap();
            let clock = self.a.clock;
            self.a.conns.last_mut().unwrap().phase = match name {
                "connecting" => Phase::Connecting { pair: Pair::new(ours), since: clock },
                "listening" => Phase::Listening { listener: self.a.listeners[0].id, since: clock },
                "open" => Phase::open(Pair::new(ours)),
                "dead" => Phase::Dead,
                other => panic!("the model has no phase {other}"),
            };
        }

        /// Returns what the module "sock" has of the socket of A's last
        /// connection, as far as the code can see it. Of a socket whose
        /// handshake is not over, the code asks only how the handshake
        /// stands. Of one whose two streams have ended, it asks nothing of
        /// the peer's FIN. Nor can it tell whether such a connection was
        /// cut: smoltcp has the socket in CLOSED once the peer acknowledges
        /// the FIN in LAST-ACK, as it has one that is cut, and an abort
        /// leaves one in TIME-WAIT as it is. smoltcp keeps what a socket
        /// that is cut held for the peer, but sends none of it.
        fn seen(&mut self) -> BTreeMap<&'static str, String> {
            let flag = |b: bool| b.to_string().to_uppercase();
            let c = self.a.conns.last_mut().unwrap();
            let s = self.a.sockets.get_mut::<Socket>(c.handle);
            let tail = match &mut c.phase {
                Phase::Open(open) => &mut open.tail,
                _ => &mut self.spare,
            };
            let (up, down) = {
                let sock = Sock::new(s, tail);
                (format!("{:?}", sock.up()).to_lowercase(), flag(sock.down_open()))
            };
            let state = s.state();
            let closed = state == tcp::State::Closed;
            let pending = Sock::opening(s) == Opening::Pending;
            let owed = match (Sock::owes(s, self.a.iface.context()), closed) {
                (false, _) => "none",
                (true, true) if s.resets_left() > 1 => "rsts",
                (true, true) => "rst",
                (true, false) => "ack",
            };
            let mut seen = BTreeMap::from([
                ("pending", flag(pending)),
                ("owed", owed.to_string()),
                ("rx", (s.recv_queue() + tail.len()).to_string()),
                ("tx", if closed { 0 } else { s.send_queue() }.to_string()),
            ]);
            if !pending {
                seen.extend([("up", up), ("down", down)]);
            }
            if !pending && !matches!(state, tcp::State::TimeWait | tcp::State::Closed) {
                let fin = matches!(state, tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing);
                seen.insert("fin", flag(fin));
            }
            seen
        }
    }

    /// Returns what a line of Stack has under `at` of the fields that a
    /// socket shows.
    fn wanted(
        f: &HashMap<String, String>,
        at: &str,
        seen: &BTreeMap<&'static str, String>,
    ) -> BTreeMap<&'static str, String> {
        seen.keys().map(|name| (*name, f[&format!("{at}.{name}")].clone())).collect()
    }

    /// Says whether a packet is a segment that acknowledges, with no
    /// bytes, and with no flag but ACK or FIN.
    fn is_ack(packet: &[u8]) -> bool {
        let header = 20 + 4 * usize::from(packet[32] >> 4);
        packet[33] & 0x10 != 0 && packet[33] & 0x06 == 0 && packet.len() == header
    }

    /// Gives one stack what the other has sent.
    fn deliver(from: &mut Stack, to: &mut Stack) {
        while let Some(packet) = from.transmit() {
            to.receive(packet);
        }
    }

    /// Has a stack turn, and returns what it sent, which the test keeps
    /// from the peer.
    fn kept(stack: &mut Stack) -> Vec<Vec<u8>> {
        stack.turn();
        std::iter::from_fn(|| stack.transmit()).collect()
    }

    /// Returns what poll is asked of a connection's pair: whether it is to
    /// report that the pair can be read, and that it can be written, and
    /// whether it watches the pair at all.
    fn polled(c: &Conn) -> (bool, bool, bool) {
        let events = c.watched.map(|(_, events)| events);
        let asks = |event| events.is_some_and(|events| events & event != 0);
        (asks(libc::POLLIN), asks(libc::POLLOUT), events.is_some())
    }

    /// Brings a connection of A to rest in the state that a line of wake
    /// has, has the line's step come to it, and says whether the
    /// connection then has cause for a pass. It is none if the stack has
    /// removed the connection. The steps of the peer are packets of a
    /// stack B. A connection that waits for its listener and has made its
    /// handshake waits for room in the listener's pair, which the test
    /// fills. Of an open connection, the line has what poll is asked of
    /// the pair, whether Ruby has left, whether the connection waits for
    /// the peer's FIN alone, and whether Ruby has ended its stream. The
    /// stack must have the connection so before the step.
    fn wakes(f: &HashMap<String, String>) -> Option<bool> {
        let (phase, by) = (f["phase"].as_str(), f["by"].as_str());
        let flag = |name: &str| f[name] == "TRUE";
        let (reads, writes) = (flag("asks.read"), flag("asks.write"));
        let (left, wait, done) = (f["left"] == "yes", f["wait"] == "yes", flag("done"));
        let (mut a, mut b) = (stack(A), stack(B));
        // Ruby holds an end of the connection of A, an end of the
        // connection of B and a listener, and it holds the connections
        // that fill the pair of the listener.
        let (mut ours, mut theirs, mut listener, mut others) = (None, None, None, Vec::new());
        // The test keeps from B what A sends: bytes, and A's FIN.
        let (mut bytes, mut fin) = (Vec::new(), Vec::new());
        let early = ["PeerAnswers", "PeerRefuses", "Ages"].contains(&by);
        match phase {
            "open" => {
                let (client, server) = connected(&mut a, &mut b);
                let (ruby, peer) = (ours.insert(client), theirs.insert(server));
                if writes {
                    // The peer sends until our end of the pair is full, and
                    // the socket holds the rest.
                    let fd = a.conns[0].watched.unwrap().0;
                    let small: libc::c_int = 4096;
                    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const small).cast(), 4) };
                    let mut at = 0;
                    while !polled(&a.conns[0]).1 {
                        assert!(at < 1 << 20, "the pair takes all that the peer sends");
                        at = write_from(peer, at, at + 4096);
                        settle(&mut a, &mut b);
                    }
                }
                // Poll is not asked to read a pair whose stream has ended,
                // or one whose socket has no room. The socket has none
                // once Ruby has written more than it holds, and the peer
                // has been given none of it.
                let full = !reads && !done;
                if full {
                    let mut at = 0;
                    while polled(&a.conns[0]).0 {
                        assert!(at < 1 << 24, "the socket takes all that Ruby writes");
                        at = write_from(ruby, at, at + 65536);
                        bytes.extend(kept(&mut a));
                    }
                } else if by == "PeerAcks" {
                    ruby.write_all(b"acknowledged").unwrap();
                    bytes = kept(&mut a);
                }
                if done {
                    // Ruby ends its stream, and A sends its FIN. The peer
                    // acknowledges it where the connection waits for the
                    // peer's FIN alone.
                    ruby.shutdown(Shutdown::Write).unwrap();
                    fin = kept(&mut a);
                    if wait {
                        fin.drain(..).for_each(|packet| b.receive(packet));
                        settle(&mut a, &mut b);
                    }
                }
                if by == "Shuts" && full {
                    // Ruby ends its stream, which our end of the pair does
                    // not read. The step shuts down Ruby's reading.
                    ruby.shutdown(Shutdown::Write).unwrap();
                    a.turn();
                }
                if left {
                    drop(ours.take());
                    a.turn();
                }
            }
            "connecting" => {
                if by == "PeerAnswers" {
                    let l = listen(&mut b, 7, 4);
                    assert_eq!(message(&l), Some(vec![status::OK]));
                    listener = Some(l);
                }
                ours = Some(connect(&mut a, B, 7));
                a.turn();
            }
            "listening" if early => {
                let l = listen(&mut a, 7, 4);
                assert_eq!(message(&l), Some(vec![status::OK]));
                listener = Some(l);
                theirs = Some(connect(&mut b, A, 7));
                b.turn();
                deliver(&mut b, &mut a);
                a.turn();
            }
            "listening" => {
                // A connection waits once the pair has no room for it.
                let (pair, ruby) = sys::socketpair(libc::SOCK_SEQPACKET).unwrap();
                let small: libc::c_int = 4096;
                unsafe {
                    libc::setsockopt(pair.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const small).cast(), 4)
                };
                a.listen(pair, 7, 32);
                let l = UnixDatagram::from(ruby);
                l.set_nonblocking(true).unwrap();
                assert_eq!(message(&l), Some(vec![status::OK]));
                listener = Some(l);
                let waits = |a: &Stack| a.conns.iter().any(|c| matches!(c.phase, Phase::Listening { .. }));
                while !waits(&a) {
                    assert!(others.len() < 64, "the listener's pair takes every connection");
                    others.push(connect(&mut b, A, 7));
                    settle(&mut a, &mut b);
                }
                theirs = others.pop();
            }
            other => panic!("the model has no phase {other} that sleeps"),
        }
        let id = a.conns.last().unwrap().id;
        let conn = |a: &Stack| a.conns.iter().find(|c| c.id == id).map(|c| (c.cause, c.handle));
        let c = a.conns.last().unwrap();
        assert_eq!(polled(c), (reads, writes, flag("asks.watched")), "poll is asked otherwise in {phase}, for {by}");
        if let Phase::Open(open) = &c.phase {
            let shape = (open.left.is_some(), open.wait.is_some(), open.pair.done());
            assert_eq!(shape, (left, wait, done), "the test leaves the connection otherwise, for {by}");
        }
        // The connection is at rest. The loop does not look at every
        // connection while the test runs, as it last looked an hour from
        // now. So nothing that the stack takes in or that poll reports
        // gives the connection cause.
        let looked = a.clock + Duration::from_secs(3600);
        a.checked = looked;
        a.ingress();
        a.stir();
        assert!(!conn(&a).unwrap().0, "the stack gives a connection {phase} cause unasked, for {by}");
        let peer = |b: &mut Stack| b.conns.last().unwrap().handle;
        match by {
            "Writes" => ours.as_mut().unwrap().write_all(b"from Ruby").unwrap(),
            "Shuts" => ours.as_mut().unwrap().shutdown(if reads { Shutdown::Write } else { Shutdown::Read }).unwrap(),
            "Closes" => drop(ours.take()),
            "Reads" => drop(read(ours.as_mut().unwrap())),
            "PeerSends" | "PeerFins" => {
                let ruby = theirs.as_mut().unwrap();
                if by == "PeerSends" {
                    ruby.write_all(b"from the peer").unwrap();
                } else {
                    ruby.shutdown(Shutdown::Write).unwrap();
                }
                b.turn();
            }
            "PeerResets" => {
                let handle = peer(&mut b);
                Sock::abort(b.sockets.get_mut::<Socket>(handle));
                b.poll();
            }
            // B takes what A sent, and acknowledges it.
            "PeerAcks" | "PeerAcksFin" => {
                if by == "PeerAcksFin" {
                    bytes.append(&mut fin);
                }
                assert!(!bytes.is_empty(), "A has sent nothing for B to acknowledge, for {by}");
                bytes.drain(..).for_each(|packet| b.receive(packet));
                b.turn();
            }
            // B answers what A sent: the SYN of A, which B takes or
            // refuses, or A's answer to the SYN of B. Or B resets the
            // handshake that A answered.
            "PeerAnswers" | "PeerRefuses" => {
                deliver(&mut a, &mut b);
                if by == "PeerRefuses" && phase == "listening" {
                    b.ingress();
                    let handle = peer(&mut b);
                    Sock::abort(b.sockets.get_mut::<Socket>(handle));
                    b.poll();
                } else {
                    b.turn();
                }
            }
            // The time comes, and the loop finds that it has when it next
            // looks at every connection.
            "Ages" => {
                a.checked = a.clock;
                age(&mut a, SYN_WAIT);
            }
            "Late" => {
                a.checked = a.clock;
                age(&mut a, if wait { FIN_WAIT } else { TCP_TIMEOUT });
            }
            "TimesOut" => {
                // The peer hears nothing of A, and answers nothing, until
                // the socket times out.
                a.checked = a.clock;
                for _ in 0..TCP_TIMEOUT.as_secs() / 30 + 2 {
                    age(&mut a, Duration::from_secs(30));
                    a.poll();
                    while a.transmit().is_some() {}
                }
                let s = a.sockets.get::<Socket>(conn(&a).unwrap().1);
                assert_eq!(s.state(), tcp::State::Closed, "the socket does not time out in {phase}");
            }
            "ListenerCloses" => drop(listener.take()),
            "RubyAccepts" => others.push(accept(listener.as_ref().unwrap())),
            "Orphan" => {
                a.orphan();
                assert!(a.closing && a.listeners.is_empty(), "orphan leaves a listener");
            }
            other => panic!("the test has no step {other}"),
        }
        deliver(&mut b, &mut a);
        a.ingress();
        a.stir();
        let time = ["Ages", "Late", "TimesOut"].contains(&by);
        assert_eq!(a.checked == looked, !time, "the loop looks at every connection otherwise, for {by}");
        conn(&a).map(|(cause, _)| cause)
    }

    #[test]
    fn the_stack_wakes_a_connection_as_the_model_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_STACK") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let mut held = 0;
        for line in text.lines().filter(|line| line.contains(r#"act |-> "wake""#)) {
            let f = fields(line);
            let woke = wakes(&f);
            if f["removed"] == "TRUE" {
                assert_eq!(woke, None, "the stack keeps a connection that the model removes, in {line}");
            } else {
                assert_eq!(woke, Some(true), "the connection has no cause for a pass, in {line}");
            }
            held += 1;
        }
        assert!(held > 80, "TLC reaches more states than {path:?} has");
        println!("{held} lines of wake, held to {}", std::path::Path::new(&path).display());
    }

    #[test]
    fn the_stack_sends_and_resets_as_the_model_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_STACK") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let mut held = 0;
        for line in text.lines() {
            let f = fields(line);
            let act = f["act"].as_str();
            if !["dispatch", "finish", "sweep"].contains(&act) {
                continue;
            }
            for peer_first in if Shaped::crosses(&f, "from") { vec![false, true] } else { vec![false] } {
                let mut t = Shaped::new(&f, "from", peer_first);
                t.plant(&f["phase"]);
                let seen = t.seen();
                assert_eq!(seen, wanted(&f, "from", &seen), "the test brings the socket otherwise to {line}");
                let (first, spent, last) = (t.a.conns[0].id, t.a.conns[1].id, t.a.conns.last().unwrap().id);
                let port = Sock::peer(t.other()).unwrap().port;
                // The first connection has a reset to send where the stack
                // sweeps, and the sweep does not wait for it. The second is
                // dead and owes nothing, and the sweep removes it. Where the
                // stack sends, it sends the reset and what the line has.
                let kept = |a: &Stack, id| a.conns.iter().any(|c| c.id == id);
                if act == "sweep" {
                    Sock::abort(t.other());
                    t.a.sweep();
                    assert!(kept(&t.a, first), "the stack removes a connection that is open, in {line}");
                    assert!(!kept(&t.a, spent), "the stack keeps a dead connection that owes nothing, in {line}");
                    assert_eq!(!kept(&t.a, last), f["swept"] == "TRUE", "the stack sweeps otherwise from {line}");
                    continue;
                }
                // abort resets each connection that has not ended, and
                // closes our end of its pair. The resets leave at the turns
                // that follow, which the lines of dispatch hold the stack to.
                // The bytes that the stack took for Ruby and had yet to
                // give the pair go with the pair, which Ruby has left. The
                // model still counts them in rx, with those of the socket.
                if act == "finish" {
                    let tail = match &t.a.conns.last().unwrap().phase {
                        Phase::Open(open) => open.tail.len(),
                        _ => 0,
                    };
                    t.a.abort();
                    assert!(t.a.transmit().is_none(), "abort sends from {line}");
                    assert!(
                        t.a.conns.iter().all(|c| matches!(c.phase, Phase::Dead)),
                        "abort leaves a connection that has not ended, from {line}"
                    );
                    let mut seen = t.seen();
                    seen.insert("rx", (seen["rx"].parse::<usize>().unwrap() + tail).to_string());
                    assert_eq!(seen, wanted(&f, "to", &seen), "abort leaves the socket otherwise from {line}");
                    continue;
                }
                // A socket that owes more than one reset sends them
                // RESET_GAP apart. The step of the model is the polls until
                // one is left.
                Sock::abort(t.other());
                t.a.poll();
                while t.socket().resets_left() > 1 {
                    age(&mut t.a, RESET_GAP);
                    t.a.poll();
                }
                t.a.sweep();
                assert!(!kept(&t.a, spent), "the stack keeps a dead connection that owes nothing, in {line}");
                let owed = f["from.owed"].clone();
                // The peer's port tells which connection a packet is of.
                let (other, sent): (Vec<Vec<u8>>, Vec<Vec<u8>>) = std::iter::from_fn(|| t.a.transmit())
                    .partition(|packet| u16::from_be_bytes([packet[22], packet[23]]) == port);
                assert!(other.len() == 1 && is_reset(&other[0]), "the stack does not reset the first, from {line}");
                let right = match owed.as_str() {
                    "rst" => sent.len() == 1 && is_reset(&sent[0]),
                    "rsts" => !sent.is_empty() && sent.iter().all(|packet| is_reset(packet)),
                    "ack" => sent.len() == 1 && is_ack(&sent[0]),
                    _ => sent.is_empty(),
                };
                assert!(right, "the stack sends {} packets where the socket owes {owed}, from {line}", sent.len());
                let gone = !kept(&t.a, last);
                assert_eq!(gone, f["swept"] == "TRUE", "the stack sweeps otherwise from {line}");
                if !gone {
                    let seen = t.seen();
                    assert_eq!(seen, wanted(&f, "to", &seen), "the socket is left otherwise from {line}");
                }
            }
            held += 1;
        }
        assert!(held > 50, "TLC reaches more states than {path:?} has");
        println!("{held} lines of dispatch, finish and sweep, held to {}", std::path::Path::new(&path).display());
    }
}
