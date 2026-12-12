//! A tunnel's thread owns the UDP socket, the WireGuard sessions and the
//! TCP stack, and serves them from one loop that never takes Ruby's GVL.

use crate::config::Config;
use crate::conn::status;
use crate::packet::describe;
use crate::peers::{Dropped, Peers};
use crate::sock::HOLD_MOST;
use crate::sys;
use crate::tcp::{Stack, PORTS};
use std::collections::VecDeque;
use std::net::{IpAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// boringtun's timers run this often.
const TICK: Duration = Duration::from_millis(250);
/// One turn of the loop takes this many datagrams from the UDP socket at
/// most. It is many because a datagram that waits in the kernel's buffer
/// is dropped when the buffer fills, and one that has been taken is not.
const UDP_BATCH: usize = 1024;

/// A command is what a call into the library asks of a tunnel's thread.
/// It carries our end of a socket pair, which is closed if the command is
/// dropped. The caller has the other end, and the thread answers on the
/// pair.
pub enum Cmd {
    Connect { fd: OwnedFd, addr: IpAddr, port: u16 },
    Listen { fd: OwnedFd, port: u16, backlog: usize },
    Tell { fd: OwnedFd, of: Of },
}

/// What a caller may ask the thread to tell of the tunnel.
#[derive(Clone, Copy)]
pub enum Of {
    /// A description of the whole tunnel, for a person to read.
    Tunnel,
    /// The state of each peer, as Peers::stats writes it.
    Peers,
    /// How many connections the tunnel has.
    Connections,
}

/// What the thread tells a caller that asked, and how much of it the
/// caller's pair has taken. It is a status of one byte, which is 0, and
/// then the text. So a caller can tell a text with nothing in it from
/// the silence of a thread that ended first.
struct Telling {
    fd: OwnedFd,
    text: Vec<u8>,
    sent: usize,
}

// The model "wake" is of what a tunnel's thread shares with the threads
// that call the library: how a call reaches the thread, how a caller is
// answered, and how the thread and its handle end. The lines of the model
// are beside the code that they describe, here and in lib.rs, and Ruby's
// part is in tunnel.rb. tools/tla gathers them, and `rake tla` checks
// them.
//
// TLA-wake@0> EXTENDS Naturals, FiniteSets
// TLA-wake@0> CONSTANTS Callers,   \* the Ruby threads that each make one call
// TLA-wake@0>           MayPanic,  \* the tunnel's thread may panic at any point
// TLA-wake@0>           Ticks,     \* poll also returns for a timer
// TLA-wake@0>           Fault      \* the fault that a variant puts in, or "none"
// TLA-wake@0> \* The state is one record, so that a step says what it changes and no more.
// TLA-wake@0> VARIABLE s
// TLA-wake@0> Start == [cmds  |-> {},      \* Shared.cmds: the callers whose command is queued
// TLA-wake@0>           dead  |-> FALSE,   \* Shared.dead
// TLA-wake@0>           stop  |-> FALSE,   \* Shared.stop
// TLA-wake@0>           woken |-> FALSE,   \* the count of the eventfd is not 0
// TLA-wake@0>           open  |-> TRUE,    \* the eventfd is open
// TLA-wake@0>           epc   |-> "top",   \* where the tunnel's thread is
// TLA-wake@0>           fd    |-> [c \in Callers |-> "none"],  \* who has the descriptor that each caller made
// TLA-wake@0>           cpc   |-> [c \in Callers |-> "idle"],  \* where each caller is
// TLA-wake@0>           kpc   |-> "idle",  \* where the thread that closes the tunnel is
// TLA-wake@0>           mon   |-> "none",  \* who holds the lock of the Ruby Tunnel
// TLA-wake@0>           held  |-> TRUE,    \* the Tunnel has the handle
// TLA-wake@0>           freed |-> FALSE]   \* the handle is freed
// TLA-wake@0> Init == s = Start
/// A tunnel's thread shares this with its handle.
pub struct Shared {
    pub cmds: Mutex<Vec<Cmd>>,
    /// The thread has ended, and takes no more commands.
    pub dead: AtomicBool,
    /// The eventfd that wakes the loop. It is closed with the handle,
    /// which is the last to hold it, once the thread has ended.
    pub eventfd: OwnedFd,
    pub stop: AtomicBool,
    /// How many milliseconds the thread may take to end its connections
    /// in order, once it is told to stop.
    pub linger: AtomicU32,
}

// TLA-wake@0> \* Shared::wake adds to the count of the eventfd, and does not wait.
// TLA-wake@0> Woke(t) == [t EXCEPT !.woken = TRUE]
// TLA-wake@0> \* Each step is written as the set of the states that it may lead to, so
// TLA-wake@0> \* that a test can ask the model what may follow a state.
// TLA-wake@0> When(cond, x) == IF cond THEN {x} ELSE {}
impl Shared {
    pub fn wake(&self) {
        sys::signal(self.eventfd.as_raw_fd());
    }
}

/// Knobs are settings for tests and for looking inside a tunnel. sp_open
/// takes them as text, with commas between them.
#[derive(Debug, Default, PartialEq)]
pub struct Knobs {
    /// `trace=N` keeps a line for each of the last N TCP packets, a
    /// million at most. The tunnel's description then has them, and
    /// smoltcp's account of each socket.
    pub trace: usize,
    /// `fail` has the thread panic when it is next asked to describe the
    /// tunnel. The tests use it to see what a failed tunnel does.
    pub fail: bool,
    /// `drop=PASS:MS` makes an outage. Once PASS datagrams have arrived,
    /// the thread drops those that arrive in the next MS milliseconds.
    pub drop: Option<(u64, Duration)>,
    /// `sack` leaves the offer of selective acknowledgement in the SYNs,
    /// which the stack otherwise takes out.
    pub sack: bool,
    /// `ports=N` has a connection from the tunnel take its local port
    /// from the first N of the range, so that a test can have a port come
    /// again soon.
    pub ports: Option<u16>,
}

impl Knobs {
    pub fn parse(text: &str) -> Result<Knobs, String> {
        let mut knobs = Knobs::default();
        for knob in text.split(',').map(str::trim).filter(|knob| !knob.is_empty()) {
            let (name, value) = knob.split_once('=').unwrap_or((knob, ""));
            let bad = || format!("bad debug knob {knob:?}");
            match name {
                "trace" => knobs.trace = value.parse::<usize>().map_err(|_| bad())?.min(1_000_000),
                "fail" if value.is_empty() => knobs.fail = true,
                "sack" if value.is_empty() => knobs.sack = true,
                "ports" => knobs.ports = Some(value.parse().ok().filter(|n| (1..=PORTS).contains(n)).ok_or_else(bad)?),
                "drop" => {
                    let (pass, ms) = value.split_once(':').ok_or_else(bad)?;
                    let ms = Duration::from_millis(ms.parse().map_err(|_| bad())?);
                    knobs.drop = Some((pass.parse().map_err(|_| bad())?, ms));
                }
                _ => return Err(bad()),
            }
        }
        Ok(knobs)
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    udp: UdpSocket,
    /// The UDP socket is an IPv6 one, which takes an IPv4 address in its
    /// mapped form.
    udp_v6: bool,
    peers: Peers,
    stack: Stack,
    /// The answers that are not yet written whole.
    telling: Vec<Telling>,
    next_tick: Instant,
    /// A command or a packet has given the stack cause for a turn.
    stirred: bool,
    /// When the stack next has a timer, as it said after its last turn.
    stack_due: Option<Instant>,
    buf: Vec<u8>,
    /// These count the datagrams that have arrived, and the packets that
    /// the stack has sent.
    datagrams: u64,
    packets: u64,
    knobs: Knobs,
    /// The lines of the trace, and the moment that their times count
    /// from.
    trace: VecDeque<String>,
    epoch: Instant,
    /// When the outage that the `drop` knob makes is over.
    drop_until: Option<Instant>,
}

impl Engine {
    /// Makes the engine of a tunnel around its UDP socket, as
    /// sys::udp_socket returns it, and the eventfd that wakes it. An error
    /// is a fault in the configuration.
    pub fn new(
        cfg: &Config,
        knobs: Knobs,
        (udp, udp_v6): (UdpSocket, bool),
        eventfd: OwnedFd,
        set: OwnedFd,
    ) -> Result<(Engine, Arc<Shared>), String> {
        let peers = Peers::new(cfg)?;
        let shared = Arc::new(Shared {
            cmds: Mutex::default(),
            dead: AtomicBool::new(false),
            eventfd,
            stop: AtomicBool::new(false),
            linger: AtomicU32::new(0),
        });
        let mut stack = Stack::new(cfg, knobs.sack, set);
        if let Some(n) = knobs.ports {
            stack.narrow_ports(n);
        }
        let engine = Engine {
            shared: shared.clone(),
            udp,
            udp_v6,
            peers,
            stack,
            telling: Vec::new(),
            next_tick: Instant::now(),
            stirred: true,
            stack_due: None,
            buf: vec![0; 65536],
            datagrams: 0,
            packets: 0,
            knobs,
            trace: VecDeque::new(),
            epoch: Instant::now(),
            drop_until: None,
        };
        Ok((engine, shared))
    }

    // TLA-wake> \* The thread takes every queued command at once, under the lock.
    // TLA-wake> ETakeTo(r) == When(r.epc = "take",
    // TLA-wake>                    [r EXCEPT !.fd = [c \in Callers |-> IF c \in r.cmds THEN "taken" ELSE r.fd[c]],
    // TLA-wake>                              !.cmds = {}, !.epc = "handle"])
    // TLA-wake> ETake == s' \in ETakeTo(s)
    // TLA-wake> \* It then does each. The thread keeps the descriptor of a command that
    // TLA-wake> \* is done, for as long as it has more to send on it, or closes it.
    // TLA-wake> EHandleTo(r) ==
    // TLA-wake>   LET taken == {c \in Callers : r.fd[c] = "taken"}
    // TLA-wake>   IN IF r.epc # "handle" THEN {}
    // TLA-wake>      ELSE IF taken # {} THEN {[r EXCEPT !.fd[c] = to] : c \in taken, to \in {"engine", "closed"}}
    // TLA-wake>      ELSE {[r EXCEPT !.epc = "turn"]}
    // TLA-wake> EHandle == s' \in EHandleTo(s)
    /// Takes the commands that have been queued, and does each.
    fn commands(&mut self) {
        seam!("take");
        let mut cmds = std::mem::take(&mut *self.shared.cmds.lock().unwrap_or_else(|e| e.into_inner())).into_iter();
        loop {
            seam!("handle", cmds);
            let Some(cmd) = cmds.next() else { return };
            self.stirred |= !matches!(cmd, Cmd::Tell { .. });
            match cmd {
                Cmd::Connect { fd, addr, port } if self.peers.reaches(&addr) => self.stack.connect(fd, addr, port),
                Cmd::Connect { fd, .. } => Stack::refuse(fd, status::NO_ROUTE),
                Cmd::Listen { fd, port, backlog } => self.stack.listen(fd, port, backlog),
                Cmd::Tell { fd, of } => {
                    // The length goes before the text, so that a caller
                    // can tell an answer that was cut short from a whole
                    // one. The thread may end before it has written all.
                    let told = self.tell_of(of);
                    let text = [&[status::OK][..], &(told.len() as u32).to_be_bytes(), told.as_bytes()].concat();
                    self.telling.push(Telling { fd, text, sent: 0 });
                }
            }
        }
    }

    /// Writes as much of each answer as its pair takes now. An answer
    /// that is written whole is dropped, which ends the stream that the
    /// caller reads. So is one whose caller has closed its end.
    fn tell(&mut self) {
        self.telling.retain_mut(|telling| {
            while telling.sent < telling.text.len() {
                match sys::send(telling.fd.as_raw_fd(), &telling.text[telling.sent..]) {
                    n if n > 0 => telling.sent += n as usize,
                    0 | sys::AGAIN => return true,
                    _ => return false,
                }
            }
            false
        });
    }

    /// Takes datagrams from the UDP socket, and gives the stack the IP
    /// packets that they carry. Returns whether it stopped with more left
    /// to take.
    fn udp_in(&mut self) -> bool {
        for _ in 0..UDP_BATCH {
            let Ok((len, from)) = self.udp.recv_from(&mut self.buf) else { return false };
            self.datagrams += 1;
            if self.dropping() {
                continue;
            }
            let from = sys::udp_from(from);
            let (udp, v6) = (&self.udp, self.udp_v6);
            let packet = self.peers.receive(&self.buf[..len], from, &mut |d, to| sys::udp_send(udp, v6, d, to));
            if let Some(packet) = packet {
                self.trace("in ", &packet);
                self.stack.receive(packet);
                self.stirred = true;
            }
        }
        true
    }

    /// Encrypts and sends the packets that the stack has queued.
    fn flush(&mut self) {
        while let Some(packet) = self.stack.transmit() {
            self.trace("out", &packet);
            self.packets += 1;
            let (udp, v6) = (&self.udp, self.udp_v6);
            self.peers.send(&packet, &mut |d, to| sys::udp_send(udp, v6, d, to));
        }
    }

    fn tick(&mut self) {
        let (udp, v6) = (&self.udp, self.udp_v6);
        self.peers.tick(&mut |d, to| sys::udp_send(udp, v6, d, to));
    }

    // TLA-wake> \* The loop turns until the thread is told to stop.
    // TLA-wake> ETopTo(r) == When(r.epc = "top", [r EXCEPT !.epc = IF r.stop THEN "refuse" ELSE "take"])
    // TLA-wake> ETop == s' \in ETopTo(s)
    pub fn run(mut self) {
        let (udp, v6) = (&self.udp, self.udp_v6);
        self.peers.start(&mut |d, to| sys::udp_send(udp, v6, d, to));
        let mut fds: Vec<libc::pollfd> = Vec::new();
        loop {
            seam!("top");
            if self.shared.stop.load(Ordering::Acquire) {
                break;
            }
            self.commands();
            self.serve(&mut fds, TICK);
        }
        self.finish(&mut fds);
        // The engine is dropped as run returns, as it is when a panic
        // unwinds.
        seam!("unwind");
    }

    // TLA-wake> \* A turn does the thread's work, which the model leaves out, and then
    // TLA-wake> \* waits in poll. In the turn the thread may be done with a descriptor
    // TLA-wake> \* that it kept, and close it: it has written an answer whole, or a
    // TLA-wake> \* connection has ended, or Ruby has closed a listener.
    // TLA-wake> Kept(r) == {c \in Callers : r.fd[c] = "engine"}
    // TLA-wake> Close(r, done) == [r EXCEPT !.fd = [c \in Callers |-> IF c \in done THEN "closed" ELSE r.fd[c]]]
    // TLA-wake> ETurnTo(r) ==
    // TLA-wake>   IF r.epc # "turn" THEN {}
    // TLA-wake>   ELSE {[Close(r, done) EXCEPT !.epc = IF Fault = "late drain" THEN "drain" ELSE "poll"]
    // TLA-wake>         : done \in SUBSET Kept(r)}
    // TLA-wake> ETurn == s' \in ETurnTo(s)
    // TLA-wake> \* poll returns when the count of the eventfd is not 0, and the count is
    // TLA-wake> \* set to 0 only then. That comes before the commands are next taken. So
    // TLA-wake> \* a wake that it clears never stood for a command that is still to be
    // TLA-wake> \* seen.
    // TLA-wake> EPollTo(r) == When(r.epc = "poll" /\ (r.woken \/ Ticks),
    // TLA-wake>                    [r EXCEPT !.epc = IF r.woken /\ Fault # "late drain" THEN "drain" ELSE "top"])
    // TLA-wake> EPoll == s' \in EPollTo(s)
    // TLA-wake> EDrainTo(r) == When(r.epc = "drain",
    // TLA-wake>                     [r EXCEPT !.woken = FALSE, !.epc = IF Fault = "late drain" THEN "poll" ELSE "top"])
    // TLA-wake> EDrain == s' \in EDrainTo(s)
    /// Makes one turn of the loop. It takes what has arrived, moves the
    /// connections, sends what they have to send, and then waits until
    /// there is more to do, or for `most` at the longest.
    fn serve(&mut self, fds: &mut Vec<libc::pollfd>, most: Duration) {
        seam!("turn");
        let more = self.udp_in();
        let ticked = Instant::now() >= self.next_tick;
        if ticked {
            self.tick();
            self.next_tick = Instant::now() + TICK;
        }
        // The stack has a turn when something concerns it: a packet or a
        // command, a pair that poll reported, a timer of its own, or the
        // tick, at which it looks at every connection. A datagram that
        // carried no packet for it is no such thing. Anyone can send
        // those, and a turn costs time for each socket that the stack
        // has.
        let reported = fds.get(2).is_none_or(|set| set.revents != 0);
        let due = self.stack_due.is_some_and(|at| Instant::now() >= at);
        if self.stirred || reported || due || ticked {
            self.stirred = false;
            self.stack.turn();
            self.flush();
            self.stack_due = self.stack.poll_delay().map(|delay| Instant::now() + delay);
        }
        self.tell();

        let mut wait = self.next_tick.saturating_duration_since(Instant::now()).min(most);
        if let Some(at) = self.stack_due {
            wait = wait.min(at.saturating_duration_since(Instant::now()));
        }
        // The turn left each connection at rest, and poll reports what
        // moves one on. Only the datagrams that were not taken do not
        // wait.
        if more {
            wait = Duration::ZERO;
        }
        fds.clear();
        fds.extend(
            [self.shared.eventfd.as_raw_fd(), self.udp.as_raw_fd(), self.stack.poll_fd()].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            }),
        );
        // An answer waits for room in its pair, or for its caller to
        // close the other end.
        fds.extend(self.telling.iter().map(|telling| libc::pollfd {
            fd: telling.fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        }));
        seam!("poll");
        if !sys::poll(fds, wait) {
            // poll could not look, which a signal does to it now and
            // then, and a limit of the process may do each time. The
            // loop goes on as if everything were reported, and does not
            // spin.
            fds.clear();
            std::thread::sleep(wait.min(Duration::from_millis(10)));
        }
        if fds.first().is_some_and(|eventfd| eventfd.revents != 0) {
            seam!("drain");
            sys::drain(self.shared.eventfd.as_raw_fd());
        }
    }

    /// Says whether the `drop` knob has the datagram that just arrived
    /// dropped.
    fn dropping(&mut self) -> bool {
        let Some((pass, span)) = self.knobs.drop else { return false };
        if self.datagrams <= pass {
            return false;
        }
        Instant::now() < *self.drop_until.get_or_insert_with(|| Instant::now() + span)
    }

    /// Keeps a line for a TCP packet that went `way`, if a trace is kept.
    /// The line shows the packet as it is inside the tunnel, where tcpdump
    /// cannot look.
    fn trace(&mut self, way: &str, packet: &[u8]) {
        if self.knobs.trace == 0 {
            return;
        }
        if let Some(line) = describe(packet) {
            if self.trace.len() == self.knobs.trace {
                self.trace.pop_front();
            }
            self.trace.push_back(format!("{:10.4} {way} {line}", self.epoch.elapsed().as_secs_f64()));
        }
    }

    /// Returns what a caller asked the thread to tell.
    fn tell_of(&self, of: Of) -> String {
        match of {
            Of::Tunnel => self.describe(),
            Of::Peers => {
                let mut text = String::new();
                self.peers.stats(&mut text);
                text
            }
            Of::Connections => format!("{}\n", self.stack.connections()),
        }
    }

    /// Describes the tunnel for a person who wants to know why something
    /// does not move.
    fn describe(&self) -> String {
        assert!(!self.knobs.fail, "the tunnel's thread was told to fail");
        let Dropped { unknown, refused, disallowed, foreign } = self.peers.dropped;
        let mut text = format!(
            "{} datagrams in: {unknown} from no peer, {refused} refused, {disallowed} from a source not allowed, \
             {foreign} to an address not the tunnel's\n\
             {} packets out\n\
             peers, each with its endpoint, the milliseconds since its handshake, and the bytes sent and received:\n",
            self.datagrams, self.packets
        );
        self.peers.stats(&mut text);
        self.stack.describe(&mut text, self.knobs.trace > 0);
        if self.knobs.trace > 0 {
            text += "the last TCP packets, each with the seconds since the tunnel started:\n";
            for line in &self.trace {
                text += line;
                text += "\n";
            }
        }
        text
    }

    // TLA-wake> \* A tunnel that is told to stop takes no more commands. It then stops
    // TLA-wake> \* listening, and serves its connections until they have ended, or for
    // TLA-wake> \* as long as it may. So it may be done with any descriptor that it kept.
    // TLA-wake> ERefuseTo(r) == When(r.epc = "refuse", [Refused(r) EXCEPT !.epc = "linger"])
    // TLA-wake> ERefuse == s' \in ERefuseTo(s)
    // TLA-wake> ELingerTo(r) ==
    // TLA-wake>   IF r.epc # "linger" THEN {} ELSE {[Close(r, done) EXCEPT !.epc = "hold"] : done \in SUBSET Kept(r)}
    // TLA-wake> ELinger == s' \in ELingerTo(s)
    // TLA-wake> \* The thread then resets every connection that has not ended, and
    // TLA-wake> \* serves on while the resets leave and for the hold after them, which
    // TLA-wake> \* has a bound. Nothing that a peer sends makes it longer, so the step
    // TLA-wake> \* that ends it is always enabled.
    // TLA-wake> EHoldTo(r) ==
    // TLA-wake>   IF r.epc # "hold" \/ Fault = "held by a peer" THEN {}
    // TLA-wake>   ELSE {[Close(r, done) EXCEPT !.epc = "unwind"] : done \in SUBSET Kept(r)}
    // TLA-wake> EHold == s' \in EHoldTo(s)
    /// Ends the connections in order, when Ruby has closed the tunnel.
    /// Each is treated as if Ruby had closed its end: what was written to
    /// it is sent, and then a FIN. The thread gives that as long as the
    /// linger allows. It then resets every connection that has not ended,
    /// so that no peer is left to wait for one that is gone, and serves
    /// until the resets have left. Where a connection was reset at SND.UNA
    /// too, the peer may have taken part of what was not acknowledged, and
    /// expect a number between the two. It answers a reset at either with
    /// a challenge ACK, and the stack answers that with a reset at the
    /// number in its ACK, which the peer takes. So the thread then serves
    /// for the whole hold that the stack gives, whatever a peer sends.
    fn finish(&mut self, fds: &mut Vec<libc::pollfd>) {
        seam!("refuse");
        self.refuse_commands();
        seam!("linger");
        self.stack.orphan();
        let until = Instant::now() + Duration::from_millis(self.shared.linger.load(Ordering::Acquire).into());
        self.serve_until(fds, until, false);
        seam!("hold");
        let hold = self.stack.abort();
        self.serve_until(fds, Instant::now() + hold.unwrap_or(HOLD_MOST), hold.is_some());
    }

    /// Serves until `until`, or sooner when every connection has ended and
    /// its socket has sent what it owed, unless `whole`. A turn comes at
    /// least every 10 ms, and at each time of the stack.
    fn serve_until(&mut self, fds: &mut Vec<libc::pollfd>, until: Instant, whole: bool) {
        while (whole || !self.stack.finished()) && Instant::now() < until {
            self.stirred = true;
            self.serve(fds, Duration::from_millis(10).min(until.saturating_duration_since(Instant::now())));
        }
    }

    // TLA-wake@0> \* refuse_commands holds the lock that a caller pushes under. So `dead`
    // TLA-wake@0> \* is set and the queue is emptied in one step. A command that is
    // TLA-wake@0> \* dropped closes its descriptor.
    // TLA-wake@0> Refused(t) == [t EXCEPT !.dead = TRUE, !.cmds = {},
    // TLA-wake@0>                         !.fd = [c \in Callers |-> IF c \in t.cmds THEN "closed" ELSE t.fd[c]]]
    /// Sees that no command is queued from now on, and drops those that
    /// are. A call queues a command under this lock, and only while `dead`
    /// is false, so none is left behind with its descriptor open.
    fn refuse_commands(&self) {
        let mut cmds = self.shared.cmds.lock().unwrap_or_else(|e| e.into_inner());
        self.shared.dead.store(true, Ordering::Release);
        cmds.clear();
    }
}

// TLA-wake> \* A panic unwinds from any point of the loop, and the return from run
// TLA-wake> \* does what a panic does. The commands that were taken and not yet done
// TLA-wake> \* are dropped first, and each closes its descriptor.
// TLA-wake> EPanicTo(r) ==
// TLA-wake>   When(MayPanic /\ r.epc \in {"top", "take", "handle", "turn", "poll", "drain", "refuse", "linger", "hold"},
// TLA-wake>        [r EXCEPT !.epc = "unwind"])
// TLA-wake> EPanic == s' \in EPanicTo(s)
// TLA-wake> EUnwindTo(r) ==
// TLA-wake>   When(r.epc = "unwind",
// TLA-wake>        [r EXCEPT !.fd = [c \in Callers |-> IF r.fd[c] = "taken" /\ Fault # "closed by hand"
// TLA-wake>                                            THEN "closed" ELSE r.fd[c]],
// TLA-wake>                  !.epc = "drop"])
// TLA-wake> EUnwind == s' \in EUnwindTo(s)
// TLA-wake> \* Drop for Engine refuses commands, whatever ended the thread.
// TLA-wake> EDropTo(r) == When(r.epc = "drop", [Refused(r) EXCEPT !.epc = "fields"])
// TLA-wake> EDrop == s' \in EDropTo(s)
// TLA-wake> \* The engine's fields are dropped last, and the descriptors that the
// TLA-wake> \* thread keeps with them. The eventfd is not among them: the handle is
// TLA-wake> \* the last to hold it. Suppose that the thread closed the eventfd here. A
// TLA-wake> \* caller may have queued a command and not yet woken the thread. It
// TLA-wake> \* would then write to a descriptor that is closed, or that is another's
// TLA-wake> \* by then.
// TLA-wake> EFieldsTo(r) ==
// TLA-wake>   When(r.epc = "fields",
// TLA-wake>        [Close(r, Kept(r)) EXCEPT !.open = @ /\ Fault # "thread closes", !.epc = "done"])
// TLA-wake> EFields == s' \in EFieldsTo(s)
/// The thread ends when run returns, or with a panic. Either way the
/// engine is dropped, and every descriptor that the thread holds is
/// closed with it. Ruby's ends then reach end of file, so a tunnel that
/// has failed looks closed to Ruby, and not silent.
impl Drop for Engine {
    fn drop(&mut self) {
        seam!("drop");
        self.refuse_commands();
        seam!("fields");
    }
}

// TLA-wake@90> Engine == \/ ETop \/ ETake \/ EHandle \/ ETurn \/ EPoll \/ EDrain
// TLA-wake@90>           \/ ERefuse \/ ELinger \/ EHold \/ EUnwind \/ EDrop \/ EFields
// TLA-wake@90> Caller(c) == CPush(c) \/ CWake(c) \/ CReturn(c)
// TLA-wake@90> Closer == KPop \/ KStop \/ KWake \/ KJoin \/ KFree \/ KReturn
// TLA-wake@90> Next == \/ Engine \/ EPanic \/ KEnter \/ Closer
// TLA-wake@90>         \/ \E c \in Callers : CEnter(c) \/ Caller(c)
// TLA-wake@90> \* Every thread runs if it can. Nobody has to call, to close or to panic.
// TLA-wake@90> Spec == /\ Init /\ [][Next]_s /\ WF_s(Engine) /\ WF_s(Closer)
// TLA-wake@90>         /\ \A c \in Callers : WF_s(Caller(c))
// TLA-wake@90>
// TLA-wake@90> \* No thread is in a call on a handle that has been freed.
// TLA-wake@90> NoUseAfterFree == s.freed => \A c \in Callers : s.cpc[c] \notin {"push", "wake"}
// TLA-wake@90> \* The eventfd is open when a thread is about to write to it.
// TLA-wake@90> Waking == {s.cpc[c] : c \in Callers} \cup {s.kpc}
// TLA-wake@90> WakeIsOpen == "wake" \in Waking => s.open
// TLA-wake@90> \* Once the thread has ended, it holds no descriptor and none waits for it.
// TLA-wake@90> NoLeak == s.epc = "done" => \A c \in Callers : s.fd[c] \in {"none", "closed"}
// TLA-wake@90> \* The handle is freed only when the thread has ended.
// TLA-wake@90> FreedLast == s.freed => s.epc = "done"
// TLA-wake@90> \* A command leaves the queue when it is taken.
// TLA-wake@90> TakenOnce == \A c \in Callers : c \in s.cmds => s.fd[c] = "queued"
// TLA-wake@90> \* A queued command is taken, or its descriptor is closed. Without the
// TLA-wake@90> \* timer, this says that no wake is lost.
// TLA-wake@90> Taken == \A c \in Callers : s.fd[c] = "queued" ~> s.fd[c] \in {"engine", "closed"}
// TLA-wake@90> \* A tunnel that is told to stop does stop, and its closer returns.
// TLA-wake@90> Stops == s.stop ~> s.kpc = "done"
// TLA-wake@90> \* A handle that is taken out of its holder is freed.
// TLA-wake@90> Released == ~s.held ~> s.freed
// TLA-wake@90> \* The count of the eventfd is set to 0 unless the thread is ending. So
// TLA-wake@90> \* the thread does not turn for ever for one wake.
// TLA-wake@90> Drained == s.woken ~> ~s.woken \/ s.epc \notin {"top", "take", "handle", "turn", "poll", "drain"}
// TLA-wake@90>
// TLA-wake@90> \* tools/tla writes the elements of Steps for the last test in this file,
// TLA-wake@90> \* which holds the threads to the model. An element is a step that the
// TLA-wake@90> \* model has from the state: the name of the step, the thread that takes
// TLA-wake@90> \* it, and a state that it may lead to. A state is written with a flag for
// TLA-wake@90> \* each caller in place of the set cmds. Each element has the constants of
// TLA-wake@90> \* its configuration, so one file holds the elements of them all. The step
// TLA-wake@90> \* "init" is the state that the model begins in.
// TLA-wake@90> Written(r) == [r EXCEPT !.cmds = [c \in Callers |-> c \in r.cmds]]
// TLA-wake@90> Step(name, who, to) ==
// TLA-wake@90>   {[callers |-> Cardinality(Callers), ticks |-> Ticks, step |-> name, who |-> who,
// TLA-wake@90>     from |-> Written(s), to |-> Written(t)] : t \in to}
// TLA-wake@90> Steps ==
// TLA-wake@90>   UNION ({Step("ETop", "engine", ETopTo(s)), Step("ETake", "engine", ETakeTo(s)),
// TLA-wake@90>           Step("EHandle", "engine", EHandleTo(s)), Step("ETurn", "engine", ETurnTo(s)),
// TLA-wake@90>           Step("EPoll", "engine", EPollTo(s)), Step("EDrain", "engine", EDrainTo(s)),
// TLA-wake@90>           Step("ERefuse", "engine", ERefuseTo(s)), Step("ELinger", "engine", ELingerTo(s)),
// TLA-wake@90>           Step("EHold", "engine", EHoldTo(s)),
// TLA-wake@90>           Step("EPanic", "engine", EPanicTo(s)), Step("EUnwind", "engine", EUnwindTo(s)),
// TLA-wake@90>           Step("EDrop", "engine", EDropTo(s)), Step("EFields", "engine", EFieldsTo(s)),
// TLA-wake@90>           Step("KEnter", "closer", KEnterTo(s)), Step("KPop", "closer", KPopTo(s)),
// TLA-wake@90>           Step("KStop", "closer", KStopTo(s)), Step("KWake", "closer", KWakeTo(s)),
// TLA-wake@90>           Step("KJoin", "closer", KJoinTo(s)), Step("KFree", "closer", KFreeTo(s)),
// TLA-wake@90>           Step("KReturn", "closer", KReturnTo(s)), Step("init", "none", When(s = Start, s))}
// TLA-wake@90>          \cup {Step("CEnter", c, CEnterTo(s, c)) : c \in Callers}
// TLA-wake@90>          \cup {Step("CPush", c, CPushTo(s, c)) : c \in Callers}
// TLA-wake@90>          \cup {Step("CWake", c, CWakeTo(s, c)) : c \in Callers}
// TLA-wake@90>          \cup {Step("CReturn", c, CReturnTo(s, c)) : c \in Callers})
//
// The model is checked without the timer, to show that no wake depends on
// it, and with a panic possible at any point.
//
// TLA-wake.cfg> SPECIFICATION Spec
// TLA-wake.cfg> CONSTANTS Callers = {"c1", "c2"}
// TLA-wake.cfg>   MayPanic = TRUE
// TLA-wake.cfg>   Ticks = FALSE
// TLA-wake.cfg>   Fault = "none"
// TLA-wake.cfg> INVARIANTS NoUseAfterFree WakeIsOpen NoLeak FreedLast TakenOnce
// TLA-wake.cfg> PROPERTIES Taken Stops Released Drained
// TLA-wake.cfg> CHECK_DEADLOCK FALSE
//
// It is checked with the timer too, and with a third caller.
//
// TLA-wake.cfg/ticking> Ticks = TRUE
// TLA-wake.cfg/three> Callers = {"c1", "c2", "c3"}
//
// Each of these variants has a fault that the code avoids, and the model
// finds each. The thread closes the eventfd as it ends:
//
// TLA-wake.cfg/thread-closes!WakeIsOpen> Fault = "thread closes"
//
// A command holds a bare descriptor, which the code closes where it
// remembers to, and unwinding closes nothing:
//
// TLA-wake.cfg/closed-by-hand!NoLeak> Fault = "closed by hand"
//
// The count of the eventfd is set to 0 after the commands are taken:
//
// TLA-wake.cfg/late-drain!Taken> Fault = "late drain"
//
// Tunnel#close takes no lock:
//
// TLA-wake.cfg/no-lock!NoUseAfterFree> Fault = "no lock"
//
// Something raises between the taking of the handle and the call that
// frees it:
//
// TLA-wake.cfg/lost-handle!Released> Fault = "lost handle"
//
// What a peer sends during the hold makes it longer. A peer may always
// send, so the hold need never end:
//
// TLA-wake.cfg/held-by-a-peer!Stops> Fault = "held by a peer"

#[cfg(test)]
mod tests {
    use super::*;

    /// The model "wake" takes this much of an eventfd.
    #[test]
    fn an_eventfd_wakes_poll_from_the_first_wake_until_it_is_drained() {
        let eventfd = sys::eventfd().unwrap();
        let woken = || sys::revents(eventfd.as_raw_fd(), libc::POLLIN) & libc::POLLIN != 0;
        assert!(!woken());
        sys::signal(eventfd.as_raw_fd());
        sys::signal(eventfd.as_raw_fd());
        assert!(woken());
        sys::drain(eventfd.as_raw_fd());
        assert!(!woken());
    }

    #[test]
    fn knobs_are_read_from_text() {
        assert_eq!(Knobs::parse("").unwrap(), Knobs::default());
        assert_eq!(Knobs::parse(" trace=40 ,").unwrap(), Knobs { trace: 40, ..Knobs::default() });
        let drop = Some((1500, Duration::from_millis(30)));
        let all = Knobs { trace: 1_000_000, fail: true, drop, sack: true, ports: Some(2) };
        assert_eq!(Knobs::parse("fail,trace=5000000,drop=1500:30,sack,ports=2").unwrap(), all);
        let bad = ["trace", "trace=x", "trace=-1", "loud", "trace=1,loud", "fail=1", "drop=5", "drop=a:b", "sack=0"];
        for bad in bad.into_iter().chain(["ports", "ports=0", "ports=16385"]) {
            let knob = bad.rsplit(',').next().unwrap();
            assert_eq!(Knobs::parse(bad).unwrap_err(), format!("bad debug knob {knob:?}"));
        }
    }

    use crate::seam::{self, Fds, Go, Schedule};
    use crate::tlc::fields;
    use crate::{config, sp_close, sp_connect, sp_connections, sp_listen, Handle};
    use libc::{c_int, c_void, pid_t};
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::os::fd::RawFd;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{mpsc, Weak};

    /// A state of the model wake, as TLC writes it, or as the test finds
    /// the code. A vector has an entry for each caller.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct Wake {
        cmds: Vec<bool>,
        dead: bool,
        stop: bool,
        woken: bool,
        open: bool,
        epc: String,
        fd: Vec<String>,
        cpc: Vec<String>,
        kpc: String,
        mon: String,
        held: bool,
        freed: bool,
    }

    impl Wake {
        /// Reads the state that a record which TLC wrote has at `at`.
        fn read(f: &HashMap<String, String>, at: &str, callers: usize) -> Wake {
            let text = |name: &str| f[&format!("{at}.{name}")].clone();
            let flag = |name: &str| text(name) == "TRUE";
            let each = |name: &str| (1..=callers).map(|c| text(&format!("{name}.c{c}"))).collect::<Vec<_>>();
            Wake {
                cmds: each("cmds").iter().map(|queued| queued == "TRUE").collect(),
                dead: flag("dead"),
                stop: flag("stop"),
                woken: flag("woken"),
                open: flag("open"),
                epc: text("epc"),
                fd: each("fd"),
                cpc: each("cpc"),
                kpc: text("kpc"),
                mon: text("mon"),
                held: flag("held"),
                freed: flag("freed"),
            }
        }
    }

    /// A step of the model, from a state to a state, with its name and the
    /// thread that takes it. The tunnel's thread is 0, caller c is c, and
    /// the thread that closes the tunnel is one more than the last caller.
    struct WakeStep {
        from: usize,
        name: String,
        who: usize,
        to: usize,
    }

    /// A caller asks the tunnel's thread for one of these. The thread
    /// refuses a connection to an address that no peer has, as it does the
    /// command. It keeps a listener until it lingers, and it keeps an
    /// answer until its next turn, in which it writes the answer whole. So
    /// the test chooses what each caller asks for by what the steps of the
    /// model do with its command.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum Ask {
        Connect,
        Listen,
        Tell,
    }

    /// The states and the steps of one configuration of the model.
    #[derive(Default)]
    struct Graph {
        callers: usize,
        states: Vec<Wake>,
        index: HashMap<Wake, usize>,
        steps: Vec<WakeStep>,
        /// The steps from each state.
        from: Vec<Vec<usize>>,
        start: Option<usize>,
    }

    /// A way to a step gives what each caller asks for, and the steps that
    /// lead from the start to the state of the step, and then the step.
    type Way = (Vec<Ask>, Vec<usize>);

    impl Graph {
        fn state(&mut self, wake: Wake) -> usize {
            if let Some(&at) = self.index.get(&wake) {
                return at;
            }
            self.states.push(wake.clone());
            self.from.push(Vec::new());
            self.index.insert(wake, self.states.len() - 1);
            self.states.len() - 1
        }

        /// Returns the callers whose commands wait for the thread after a
        /// step, in the order in which they were queued. Returns None if
        /// the code cannot take the step in the test when the callers ask
        /// for `asks`, and their commands waited in `order` before it. The
        /// model lets the thread do the commands that it took in any order,
        /// and the code does them in the order of the queue. The model lets
        /// the thread close what it keeps at any turn, as it lingers and as
        /// it holds on after, and in the test the code closes an answer at
        /// its next turn and a listener as it lingers.
        fn follow(&self, step: &WakeStep, order: &[usize], asks: &[Ask]) -> Option<Vec<usize>> {
            let (from, to) = (&self.states[step.from], &self.states[step.to]);
            for c in 0..self.callers {
                let (was, is) = (from.fd[c].as_str(), to.fd[c].as_str());
                let able = match (step.name.as_str(), was) {
                    ("EHandle", "taken") if is != "taken" => {
                        order.first() == Some(&c) && (is == "closed") == (asks[c] == Ask::Connect)
                    }
                    ("ETurn", "engine") => (is == "closed") == (asks[c] == Ask::Tell),
                    ("ELinger", "engine") => (is == "closed") == (asks[c] == Ask::Listen),
                    ("EHold", "engine") => is == "engine",
                    _ => true,
                };
                if !able {
                    return None;
                }
            }
            let mut after: Vec<usize> =
                order.iter().copied().filter(|&c| ["queued", "taken"].contains(&to.fd[c].as_str())).collect();
            after.extend((0..self.callers).filter(|&c| from.fd[c] == "none" && to.fd[c] == "queued"));
            Some(after)
        }

        /// Returns ways that the code can take in the test, so that it
        /// takes each step that follow lets it take, with each command that
        /// the step moves or closes. Returns too how many steps and states
        /// of the model the ways pass through.
        fn ways(&self) -> (Vec<Way>, usize, usize) {
            let start = self.start.expect("the model has a state that it begins in");
            let (mut ways, mut done, mut steps, mut states) =
                (Vec::new(), HashSet::new(), HashSet::new(), HashSet::new());
            for n in 0..3usize.pow(self.callers as u32) {
                let asks: Vec<Ask> = (0..self.callers)
                    .map(|c| [Ask::Connect, Ask::Listen, Ask::Tell][n / 3usize.pow(c as u32) % 3])
                    .collect();
                // A state of the code is a state of the model with the
                // order of the commands that wait for the thread. Each
                // comes once, with the step that it was first reached by.
                let mut reached = vec![(start, Vec::new(), None)];
                let mut seen = HashSet::from([(start, Vec::new())]);
                let mut at = 0;
                while at < reached.len() {
                    let (state, order) = (reached[at].0, reached[at].1.clone());
                    states.insert(state);
                    for &step in &self.from[state] {
                        let Some(after) = self.follow(&self.steps[step], &order, &asks) else { continue };
                        steps.insert(step);
                        let (from, to) = (&self.states[state], &self.states[self.steps[step].to]);
                        let mut moved = (0..self.callers).filter(|&c| from.fd[c] != to.fd[c]).peekable();
                        let new = if moved.peek().is_none() {
                            done.insert((step, None))
                        } else {
                            moved.fold(false, |new, c| done.insert((step, Some((c, asks[c])))) | new)
                        };
                        if new {
                            let mut way = vec![step];
                            let mut back = at;
                            while let Some((before, by)) = reached[back].2 {
                                way.push(by);
                                back = before;
                            }
                            way.reverse();
                            ways.push((asks.clone(), way));
                        }
                        if seen.insert((self.steps[step].to, after.clone())) {
                            reached.push((self.steps[step].to, after, Some((at, step))));
                        }
                    }
                    at += 1;
                }
            }
            (ways, steps.len(), states.len())
        }
    }

    /// The test plays Ruby's part of the model. It keeps the lock of the
    /// Tunnel, the holder of its handle, and what each call returned.
    struct Ruby {
        lock: Mutex<()>,
        state: Mutex<Held>,
    }

    struct Held {
        holder: Option<usize>,
        mon: String,
        /// The descriptor that each call returned, or its errno made
        /// negative.
        made: Vec<Option<c_int>>,
    }

    /// A schedule holds the threads of this tunnel: its own thread, a
    /// thread for each caller, and one that closes it.
    struct Run {
        schedule: Arc<Schedule>,
        ruby: Arc<Ruby>,
        threads: Vec<std::thread::JoinHandle<()>>,
        shared: Weak<Shared>,
        /// The number of the eventfd, and a descriptor of the same eventfd
        /// that the test keeps, which tells the number from another
        /// descriptor that has it later.
        eventfd: RawFd,
        watch: OwnedFd,
        port: u16,
        /// The tunnel's thread and the thread that closes it, as the kernel
        /// numbers them.
        tids: [pid_t; 2],
        /// Both ends of each caller's pair, ours first, each by its number
        /// and its inode, from the seam at which the caller has made it.
        pairs: Vec<Option<[(RawFd, u64); 2]>>,
        /// This says, of each caller that has pushed, whether the model
        /// refused it.
        refused: Vec<Option<bool>>,
        /// Each caller that was refused, and was seen to drop both ends of
        /// its pair.
        dropped: Vec<bool>,
        /// Shared.dead and Shared.stop, as they were last seen.
        flags: (bool, bool),
    }

    impl Run {
        fn new(cfg: &Config, asks: &[Ask]) -> Run {
            let callers = asks.len();
            let udp = sys::udp_socket(0).unwrap();
            let port = udp.0.local_addr().unwrap().port();
            let (engine, shared) =
                Engine::new(cfg, Knobs::default(), udp, sys::eventfd().unwrap(), sys::epoll().unwrap()).unwrap();
            let (eventfd, watch) = (shared.eventfd.as_raw_fd(), shared.eventfd.try_clone().unwrap());
            let schedule = Schedule::new(callers + 2);
            let (tid, told) = mpsc::channel();
            let (held, engine_tid) = (schedule.clone(), tid.clone());
            let thread = std::thread::spawn(move || {
                engine_tid.send((0, unsafe { libc::gettid() })).unwrap();
                let _ended = held.hold(0);
                engine.run();
            });
            let weak = Arc::downgrade(&shared);
            let handle = Box::into_raw(Box::new(Handle { shared, thread: Some(thread), port })) as usize;
            let state = Held { holder: Some(handle), mon: "none".into(), made: vec![None; callers] };
            let ruby = Arc::new(Ruby { lock: Mutex::new(()), state: Mutex::new(state) });
            let mut threads = Vec::new();
            for (c, &ask) in asks.iter().enumerate() {
                let (schedule, ruby) = (schedule.clone(), ruby.clone());
                threads.push(std::thread::spawn(move || {
                    let _ended = schedule.hold(c + 1);
                    seam::at("enter", &[]);
                    // A caller that the test did not let in makes no call.
                    if schedule.is_free() {
                        return;
                    }
                    let _lock = ruby.lock.lock().unwrap();
                    let handle = {
                        let mut held = ruby.state.lock().unwrap();
                        held.mon = format!("c{}", c + 1);
                        held.holder.expect("a caller comes in only while the Tunnel has its handle") as *mut c_void
                    };
                    // Each listener has a port of its own.
                    let port = 1000 + c as c_int;
                    let made = unsafe {
                        match ask {
                            Ask::Connect => sp_connect(handle, c"10.9.0.2".as_ptr(), port),
                            Ask::Listen => sp_listen(handle, port, 1),
                            Ask::Tell => sp_connections(handle),
                        }
                    };
                    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    ruby.state.lock().unwrap().made[c] = Some(if made < 0 { -errno } else { made });
                    seam::at("return", &[]);
                    ruby.state.lock().unwrap().mon = "none".into();
                }));
            }
            let held = schedule.clone();
            let (closing, ruby2) = (callers + 1, ruby.clone());
            threads.push(std::thread::spawn(move || {
                tid.send((1, unsafe { libc::gettid() })).unwrap();
                let _ended = held.hold(closing);
                seam::at("enter", &[]);
                let _lock = ruby2.lock.lock().unwrap();
                ruby2.state.lock().unwrap().mon = "closer".into();
                seam::at("pop", &[]);
                let handle = ruby2.state.lock().unwrap().holder.take();
                if let Some(handle) = handle {
                    unsafe { sp_close(handle as *mut c_void, 0) };
                }
                seam::at("return", &[]);
                ruby2.state.lock().unwrap().mon = "none".into();
            }));
            let mut tids = [0; 2];
            for (who, tid) in told.iter().take(2) {
                tids[who] = tid;
            }
            let flags = (false, false);
            let (pairs, refused, dropped) = (vec![None; callers], vec![None; callers], vec![false; callers]);
            Run { schedule, ruby, threads, shared: weak, eventfd, watch, port, tids, pairs, refused, dropped, flags }
        }

        /// Returns the caller whose end of its pair a descriptor of a
        /// command is.
        fn caller(&self, fd: RawFd) -> usize {
            let ino = inode(fd);
            let caller = self.pairs.iter().position(|pair| pair.is_some_and(|[(_, ours), _]| Some(ours) == ino));
            caller.expect("a command carries our end of the pair that a caller made")
        }

        /// Returns the state of the model that the code is in.
        fn see(&mut self) -> Wake {
            let callers = self.pairs.len();
            let at = self.schedule.settle();
            let place = |who: usize| match at[who] {
                None => "done".to_string(),
                Some("enter") => "idle".to_string(),
                Some(seam) => seam.to_string(),
            };
            let epc = place(0);
            // A caller names its pair at the seam of its push.
            for c in 0..callers {
                if at[c + 1] == Some("push") && self.pairs[c].is_none() {
                    let ends: Vec<_> = self.schedule.fds(c + 1).iter().map(|&fd| (fd, inode(fd).unwrap())).collect();
                    self.pairs[c] = Some(ends.try_into().expect("a caller has the two ends of its pair at its push"));
                }
            }
            let mut queued = vec![false; callers];
            // Once the handle is freed, nothing changes Shared.
            if let Some(shared) = self.shared.upgrade() {
                let cmds = shared.cmds.try_lock().expect("no thread holds the lock of the commands at a seam");
                for cmd in cmds.iter() {
                    let mut fds = Vec::new();
                    cmd.fds(&mut fds);
                    queued[self.caller(fds[0])] = true;
                }
                self.flags = (shared.dead.load(Ordering::Acquire), shared.stop.load(Ordering::Acquire));
            }
            // The thread names the commands that it has taken and not yet
            // done, where it does each.
            let mut taken = vec![false; callers];
            for fd in self.schedule.fds(0) {
                taken[self.caller(fd)] = true;
            }
            let held = self.ruby.state.lock().unwrap();
            let mut fd = Vec::new();
            for c in 0..callers {
                let to = match (self.pairs[c], held.made[c]) {
                    (None, _) => "none",
                    // A caller that has its pair has not pushed.
                    (Some([(ours, _), _]), _) if self.schedule.fds(c + 1).contains(&ours) => "none",
                    _ if queued[c] => "queued",
                    _ if taken[c] => "taken",
                    // A caller that the model refuses fails as a call on a
                    // tunnel that has ended. One that it lets push is given
                    // Ruby's end, below.
                    (Some(pair), made) if self.refused[c] == Some(true) => {
                        let refused = Some(-libc::ENETDOWN);
                        assert_eq!(made, refused, "a call is refused otherwise than as a tunnel that has ended");
                        // A caller that is refused drops both ends of its
                        // pair. An inode is not used again while the test
                        // runs, so an end that is closed stays so.
                        self.dropped[c] |= pair.iter().all(|&(_, ino)| !open_anywhere(ino));
                        if self.dropped[c] {
                            "closed"
                        } else {
                            "refused, with an end of its pair open"
                        }
                    }
                    (Some([(ours, ino), (theirs, their_ino)]), made) => {
                        assert!(made.is_none_or(|made| made == theirs), "a call returns the other end of its pair");
                        assert_eq!(inode(theirs), Some(their_ino), "Ruby's end of the pair is open");
                        // Ruby's end hangs up once no descriptor of our end
                        // is open, and the number of our end tells whether
                        // it is the one that the command carried. A thread
                        // that looks at a descriptor holds its socket for a
                        // moment, and a socket closed meanwhile is let go
                        // only then, so the test waits a second at most for
                        // the hangup once our number is closed. A copy of
                        // our end that is shut down hangs up Ruby's end too,
                        // so an end that is closed has no descriptor left.
                        let same = inode(ours) == Some(ino);
                        let open = !hangs_up(theirs, if same { Duration::ZERO } else { Duration::from_secs(1) });
                        match (open, same) {
                            (true, true) => "engine",
                            (false, false) if !open_anywhere(ino) => "closed",
                            (_, false) => "closed, with another descriptor of our end open",
                            (false, true) => "open, and Ruby's end hung up",
                        }
                    }
                };
                fd.push(to.to_string());
            }
            Wake {
                cmds: queued,
                dead: self.flags.0,
                stop: self.flags.1,
                woken: sys::revents(self.watch.as_raw_fd(), libc::POLLIN) & libc::POLLIN != 0,
                open: same(self.eventfd, self.watch.as_raw_fd()),
                epc,
                fd,
                cpc: (1..=callers).map(place).collect(),
                kpc: place(callers + 1),
                mon: held.mon.clone(),
                held: held.holder.is_some(),
                freed: self.shared.strong_count() == 0,
            }
        }

        /// Lets a thread take a step of the model from one state to
        /// another, and returns the state that the code is in afterwards.
        fn take(&mut self, step: &WakeStep, (from, to): (&Wake, &Wake), tick: &UdpSocket) -> Wake {
            // With Ticks, poll may return for a timer. A datagram has it
            // return at once for the UDP socket, which is the same to the
            // model.
            if step.name == "EPoll" && !from.woken {
                tick.send_to(b"tick", ("127.0.0.1", self.port)).unwrap();
            }
            // The model refuses a caller at its push, or queues its
            // command and has it wake the thread.
            if step.name == "CPush" {
                self.refused[step.who - 1] = Some(to.cpc[step.who - 1] == "return");
            }
            self.schedule.go(step.who, if step.name == "EPanic" { Go::Panic } else { Go::Step });
            self.see()
        }

        /// Lets the threads go on, which closes the tunnel, and closes
        /// Ruby's ends.
        fn end(self) {
            self.schedule.end();
            for thread in self.threads {
                thread.join().unwrap();
            }
            assert_eq!(self.shared.strong_count(), 0, "the handle is freed");
            for &made in self.ruby.state.lock().unwrap().made.iter().flatten() {
                if made >= 0 {
                    unsafe { libc::close(made) };
                }
            }
        }
    }

    /// Returns the inode of an open descriptor, which tells it from one
    /// that has its number later.
    fn inode(fd: RawFd) -> Option<u64> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(fd, &raw mut stat) } == 0).then_some(stat.st_ino)
    }

    /// Says whether the other end of a socket pair hangs up within the
    /// time.
    fn hangs_up(fd: RawFd, within: Duration) -> bool {
        let until = Instant::now() + within;
        loop {
            // poll tells of a hangup whatever it is asked.
            let mut p = [libc::pollfd { fd, events: 0, revents: 0 }];
            sys::poll(&mut p, until.saturating_duration_since(Instant::now()));
            if p[0].revents & libc::POLLHUP != 0 || Instant::now() >= until {
                return p[0].revents & libc::POLLHUP != 0;
            }
        }
    }

    /// Says whether a descriptor of this process is open on the socket that
    /// has the inode.
    fn open_anywhere(ino: u64) -> bool {
        let socket = format!("socket:[{ino}]");
        let fds = std::fs::read_dir("/proc/self/fd").unwrap();
        fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|to| to.as_os_str() == socket.as_str()))
    }

    /// Says whether a number is open, as a descriptor of the file that
    /// `of` is a descriptor of.
    fn same(fd: RawFd, of: RawFd) -> bool {
        let pid = std::process::id() as libc::c_long;
        // KCMP_FILE is 0.
        unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 && libc::syscall(libc::SYS_kcmp, pid, pid, 0, fd, of) == 0 }
    }

    /// Returns the system call that thread `tid` of this process waits in,
    /// as Linux gives it: its number and then its arguments, in
    /// hexadecimal. A thread that waits in none is "running", and one that
    /// has ended has nothing.
    fn waits_in(tid: pid_t) -> Vec<String> {
        let text = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")).unwrap_or_default();
        text.split_whitespace().map(str::to_string).collect()
    }

    /// Says whether the model has the thread that closes the tunnel wait
    /// in a state, in join until the tunnel's thread has ended. The model
    /// has poll wait for a wake too, but the code also ends the wait at a
    /// timer.
    fn waiting(g: &Graph, state: usize) -> bool {
        let w = &g.states[state];
        w.kpc == "join" && w.epc != "done"
    }

    /// Brings a new tunnel along a way of the model, and checks the state
    /// of the code after each step. If `wait`, it then lets the thread
    /// that closes the tunnel go on, and checks that it waits.
    fn replay(g: &Graph, (asks, way): &Way, wait: bool, cfg: &Config, tick: &UdpSocket) -> Result<(), String> {
        let mut run = Run::new(cfg, asks);
        let (begun, start) = (run.see(), &g.states[g.start.unwrap()]);
        if begun != *start {
            return Err(format!("a new tunnel is {begun:?}, and the model begins in {start:?}"));
        }
        for (n, step) in way.iter().map(|&step| &g.steps[step]).enumerate() {
            let (from, to) = (&g.states[step.from], &g.states[step.to]);
            let now = run.take(step, (from, to), tick);
            if now != *to {
                let path: Vec<String> =
                    way[..n].iter().map(|&i| format!("{} of {}", g.steps[i].name, g.steps[i].who)).collect();
                let other = g.index.get(&now).is_some_and(|&now| {
                    g.from[step.from].iter().any(|&e| g.steps[e].to == now && g.steps[e].name == step.name)
                });
                return Err(format!(
                    "with the callers asking {asks:?}, after {path:?}, {} of {} leads from {from:?} to {now:?}, \
                     where the model has {to:?}{}",
                    step.name,
                    step.who,
                    if other { ", and it also has the step that the code took" } else { "" }
                ));
            }
        }
        if wait {
            if run.schedule.nudge(g.callers + 1, Duration::from_millis(20)) {
                return Err(format!(
                    "the thread that closes the tunnel goes on to {:?}, and the model has it wait",
                    run.see()
                ));
            }
            // It must come to wait as pthread_join waits: for the futex
            // that holds the number of the thread, which the kernel clears
            // as the thread ends, with no timeout. The arguments of futex
            // are its address, the operation, the value that it waits on
            // and the timeout.
            let joins = [libc::SYS_futex.to_string(), format!("{:#x}", run.tids[0]), "0x0".into()];
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if run.schedule.stopped(g.callers + 1) {
                    return Err(format!(
                        "the thread that closes the tunnel goes on to {:?}, and the model has it wait",
                        run.see()
                    ));
                }
                let call = waits_in(run.tids[1]);
                if [call.first(), call.get(3), call.get(4)] == [Some(&joins[0]), Some(&joins[1]), Some(&joins[2])] {
                    break;
                }
                if Instant::now() > deadline {
                    return Err(format!(
                        "the thread that closes the tunnel waits in {call:?}, and not for thread {} to end",
                        run.tids[0]
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        run.end();
        Ok(())
    }

    #[test]
    fn the_threads_of_a_tunnel_take_each_step_of_the_model_wake() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_WAKE_STEPS") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let mut graphs: BTreeMap<(usize, bool), Graph> = BTreeMap::new();
        for line in text.lines() {
            let f = fields(line);
            let callers = f["callers"].parse::<usize>().unwrap();
            let g =
                graphs.entry((callers, f["ticks"] == "TRUE")).or_insert_with(|| Graph { callers, ..Graph::default() });
            let (from, to) = (g.state(Wake::read(&f, "from", callers)), g.state(Wake::read(&f, "to", callers)));
            if f["step"] == "init" {
                g.start = Some(from);
                continue;
            }
            let who = match f["who"].as_str() {
                "engine" => 0,
                "closer" => callers + 1,
                caller => caller.strip_prefix('c').and_then(|c| c.parse().ok()).expect("a caller"),
            };
            g.from[from].push(g.steps.len());
            g.steps.push(WakeStep { from, name: f["step"].clone(), who, to });
        }
        // The tunnel has no peer, and a connection to any address is
        // refused.
        let key = crate::keys::encode(&[1; 32]);
        let cfg = config::parse(&format!("[Interface]\nPrivateKey = {key}\nAddress = 10.9.0.1")).unwrap();
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
        for (&(callers, ticks), g) in &graphs {
            // The code does the commands that it took in the order of the
            // queue, and closes an answer and a listener where it does. So
            // in the test it takes only some of the steps that the model
            // has, and comes to only some of the states.
            let (ways, steps, states) = g.ways();
            // The first way that ends in a state where a thread waits
            // checks that it does.
            let mut ended = HashSet::new();
            let waits: Vec<bool> = ways
                .iter()
                .map(|(_, way)| g.steps[*way.last().unwrap()].to)
                .map(|end| ended.insert(end) && waiting(g, end))
                .collect();
            let (next, failed) = (AtomicUsize::new(0), Mutex::new(None));
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        let tick = UdpSocket::bind("127.0.0.1:0").unwrap();
                        loop {
                            let at = next.fetch_add(1, Ordering::Relaxed);
                            if at >= ways.len() || failed.lock().unwrap().is_some() {
                                break;
                            }
                            // A thread that panics, or that waits for ever,
                            // fails the replay, and the others stop.
                            let replayed =
                                catch_unwind(AssertUnwindSafe(|| replay(g, &ways[at], waits[at], &cfg, &tick)));
                            let replayed = replayed.unwrap_or_else(|e| {
                                let text = e.downcast_ref::<&str>().map(|text| text.to_string());
                                Err(e.downcast_ref::<String>().cloned().or(text).unwrap_or_else(|| "a panic".into()))
                            });
                            if let Err(e) = replayed {
                                failed.lock().unwrap().get_or_insert(e);
                            }
                        }
                    });
                }
            });
            if let Some(e) = failed.into_inner().unwrap() {
                panic!("{callers} callers{}: {e}", if ticks { " and a timer" } else { "" });
            }
            println!(
                "{callers} callers{}: the test takes {steps} of the {} steps, along {} ways, and comes to {states} of the {} states, in {} of which the closer waits",
                if ticks { " and a timer" } else { "" },
                g.steps.len(),
                ways.len(),
                g.states.len(),
                waits.iter().filter(|&&wait| wait).count()
            );
        }
        // `rake conform` stops unless a test prints that it held the code
        // to the file.
        println!("{} lines, held to {}", text.lines().count(), std::path::Path::new(&path).display());
    }
}
