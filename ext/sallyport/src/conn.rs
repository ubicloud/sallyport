//! This file has what one TCP connection of a tunnel does, for the whole
//! of its life. A connection goes through phases, and step moves it on.
//! An open connection has a Unix socket pair and a TCP socket, and carry
//! moves bytes between the two.
//!
//! The file asks nothing of the kernel or of smoltcp but through pair.rs,
//! ctl.rs and sock.rs. The model "conn" is of what is here and of the
//! part of the stack's loop that turns it, which is in tcp.rs.

use crate::ctl::{Ctl, Sent};
use crate::pair::{Gave, Hangup, Pair, PairCalls, Took};
use crate::sock::{Opening, Resets, Sock, SockCalls, Socket, Up, TCP_TIMEOUT};
use crate::sys;
use std::collections::VecDeque;
use std::time::Duration;

/// A handshake is given this long, whichever side began it. Linux gives
/// one that it began about as long. It is less than a socket's timeout,
/// so a socket that closes while it connects was reset by the peer.
pub const SYN_WAIT: Duration = Duration::from_secs(120);
/// A connection that Ruby has closed is given this long to hear the
/// peer's FIN, once the peer has acknowledged ours. Linux gives as long.
pub const FIN_WAIT: Duration = Duration::from_secs(60);

/// The tunnel's thread first sends one of these bytes on the pair of an
/// outbound connection, and on the pair of a listener.
pub mod status {
    pub const OK: u8 = 0;
    pub const REFUSED: u8 = 1;
    pub const TIMED_OUT: u8 = 2;
    pub const NO_ROUTE: u8 = 3;
    pub const NO_PORT: u8 = 4;
    pub const IN_USE: u8 = 5;
}

/// A connection is in one of these phases, and a phase holds what the
/// connection has only then. Each time is read from the stack's clock. A
/// test gives a phase a pair of the model, which is why the pair is of a
/// kind that `P` names.
pub enum Phase<P = Pair> {
    /// The SYN is sent, and Ruby waits on its end of the pair for the
    /// status.
    Connecting {
        pair: P,
        since: Duration,
    },
    /// The socket waits for the handshake that a SYN began. There is no
    /// pair yet.
    Listening {
        listener: u64,
        since: Duration,
    },
    Open(Open<P>),
    /// The connection is closed to Ruby and has no pair. Its socket stays
    /// until it has sent what it owes the peer, which it does in the turn
    /// that ended the connection.
    Dead,
}

/// What an open connection has besides its socket.
pub struct Open<P = Pair> {
    pub pair: P,
    /// When poll first reported a hangup on our end. Either Ruby has
    /// closed its end, or each side has shut down its writing, which poll
    /// does not tell apart. In both cases Ruby has no more to say, and
    /// has been told all that it will be.
    pub left: Option<Duration>,
    /// Since when the connection has waited for nothing but the peer's
    /// FIN: Ruby has left, and the peer has acknowledged our FIN.
    pub wait: Option<Duration>,
    /// The tail holds what the peer sent last and Ruby has yet to be
    /// given, once that is taken out of the socket's buffer.
    pub tail: VecDeque<u8>,
}

impl<P> Phase<P> {
    /// Returns the phase of a connection that has just become open.
    pub fn open(pair: P) -> Phase<P> {
        Phase::Open(Open { pair, left: None, wait: None, tail: VecDeque::new() })
    }
}

// TLA-conn@20> \* A pass ends in one of these ways. A connection that is closed or reset
// TLA-conn@20> \* keeps its socket, as Phase::Dead, until the socket has sent what it owes.
// TLA-conn@20> \* That is a reset, or the ACK of the peer's FIN. A tunnel that is closing
// TLA-conn@20> \* resets a connection as Sock::reset does.
// TLA-conn@20> Rest(t) == [t EXCEPT !.at = "idle"]
// TLA-conn@20> Dead(t) == [t EXCEPT !.phase = IF Fault = "remove at once" THEN "removed" ELSE "dead",
// TLA-conn@20>                      !.old = FALSE, !.at = "idle"]
// TLA-conn@20> Close(t) == Dead(t)
// TLA-conn@20> Abort(t) == Dead([t EXCEPT !.k = IF t.closing THEN K!Resets(@) ELSE K!Abort(@)])
/// A pass over a connection ends in one of these ways.
enum Fate {
    /// The connection goes on.
    Rest,
    /// Close our end of the pair. The TCP connection has ended by itself.
    Close,
    /// Close our end of the pair, and reset the TCP connection.
    Abort,
}

// The module "stream" is what a connection promises to Ruby and to the
// peer. It has no word of sockets or of descriptors, and the model "conn"
// below is checked to keep it.
//
// TLA-stream> \* This is what one connection promises to Ruby and to the peer, whatever
// TLA-stream> \* carries it. A connection has two streams. One goes down, from the peer
// TLA-stream> \* to Ruby, and one goes up, from Ruby to the peer. A state of a stream is
// TLA-stream> \* a record with these fields.
// TLA-stream> \*   src     how many bytes its writer wrote and the stack has yet to pass on
// TLA-stream> \*   dst     how many bytes the stack passed on and its reader has yet to take
// TLA-stream> \*   open    the stack has not ended the stream for its reader
// TLA-stream> \*   done    its writer will write no more
// TLA-stream> \* A state of the connection has the two streams and these fields.
// TLA-stream> \*   cut     the connection is reset, or it timed out, or it was aborted
// TLA-stream> \*           once both streams had ended, which sends nothing
// TLA-stream> \*   gone    the peer cut it, or is silent for good
// TLA-stream> \*   left    Ruby has left, and no more can pass between it and the stack
// TLA-stream> \*   late    Ruby is owed no more time
// TLA-stream> \*   unread  the peer sent bytes that Ruby has not read
// TLA-stream> EXTENDS Naturals
// TLA-stream> \* The stack loses no byte of a stream and adds none, unless the connection
// TLA-stream> \* is cut. A step keeps the bytes, or the reader takes some, or the writer
// TLA-stream> \* gives one. A writer that is done gives no more.
// TLA-stream> Flows(a, b, cut) ==
// TLA-stream>   /\ \/ cut
// TLA-stream>      \/ b.src + b.dst = a.src + a.dst
// TLA-stream>      \/ b.src = a.src /\ b.dst <= a.dst
// TLA-stream>      \/ b.src = a.src + 1 /\ b.dst = a.dst /\ ~a.done
// TLA-stream>   \* It ends a stream once, when the writer is done and all that it wrote
// TLA-stream>   \* is passed on.
// TLA-stream>   /\ ~a.open => ~b.open
// TLA-stream>   /\ a.open /\ ~b.open => cut \/ (b.src = 0 /\ b.done)
// TLA-stream> \* The stack cuts a connection only for a cause. The peer cut it or is
// TLA-stream> \* gone. Or Ruby has left, and its time is up or it left bytes unread.
// TLA-stream> Cuts(a, b) == ~a.cut /\ b.cut => b.gone \/ (a.left /\ (a.late \/ a.unread))
// TLA-stream> Step(a, b) == Flows(a.down, b.down, b.cut) /\ Flows(a.up, b.up, b.cut) /\ Cuts(a, b)
//
// The model "conn" is of one connection for the whole of its life: how
// step answers a Ruby that makes a connection, and hands it one that a
// peer made, how carry moves bytes between the pair and the socket, what
// poll is asked about the pair, and how the connection ends. Its pair is
// the module "pair", in pair.rs, and its socket is the module "sock", in
// sock.rs. The lines of the model are beside the code that they describe.
// Those for what the stack's loop does are in tcp.rs. `rake tla` checks
// the model.
//
// TLA-conn@0> EXTENDS Naturals
// TLA-conn@0> CONSTANTS Budget,   \* how many bytes each side may write
// TLA-conn@0>           TxCap,    \* how many bytes the socket holds to send
// TLA-conn@0>           RxCap,    \* how many bytes the socket holds for Ruby
// TLA-conn@0>           PairCap,  \* how many bytes the pair holds each way
// TLA-conn@0>           Fault     \* the fault that a variant puts in, or "none"
// TLA-conn@0> \* The pair is the one that pair.rs describes, and the socket is the one
// TLA-conn@0> \* that sock.rs describes. The model has no more of the kernel or of
// TLA-conn@0> \* smoltcp than those two.
// TLA-conn@0> P == INSTANCE pair
// TLA-conn@0> K == INSTANCE sock
// TLA-conn@0> Min(a, b) == IF a < b THEN a ELSE b
// TLA-conn@0> \* The state is one record, so that a step says what it changes and no more.
// TLA-conn@0> VARIABLE s
// TLA-conn@0> \* A connection begins when Ruby makes it, or when a SYN arrives for a
// TLA-conn@0> \* listener.
// TLA-conn@0> Init == \E first \in {"connecting", "listening"} : s = [
// TLA-conn@0>   p       |-> P!New,    \* the pair
// TLA-conn@0>   k       |-> K!New,    \* the socket
// TLA-conn@0>   phase   |-> first,    \* "connecting", "listening", "open", "dead" or "removed"
// TLA-conn@0>   old     |-> FALSE,    \* the handshake is SYN_WAIT old
// TLA-conn@0>   said    |-> "none",   \* what Ruby was told of the attempt: "ok", "refused" or "timedout"
// TLA-conn@0>   listens |-> TRUE,     \* Ruby has not closed the listener
// TLA-conn@0>   room    |-> TRUE,     \* the listener's pair has room for a connection
// TLA-conn@0>   left    |-> "no",     \* Open.left is "no", "yes" or "late" (TCP_TIMEOUT ago)
// TLA-conn@0>   wait    |-> "no",     \* Open.wait is "no", "yes" or "late" (FIN_WAIT ago)
// TLA-conn@0>   closing |-> FALSE,    \* Stack.closing
// TLA-conn@0>   at      |-> "idle",   \* where the thread is in a pass over the connection
// TLA-conn@0>   kick    |-> FALSE]    \* poll will return, whatever it reports of the pair
// TLA-conn@0> Early == {"connecting", "listening"}
// TLA-conn@0> Live == Early \cup {"open"}
//
// The model takes this much of Ruby, of the peer and of time.
//
// TLA-conn@10> \* Ruby has its end of the pair from the first for a connection that it
// TLA-conn@10> \* makes. Tunnel#connect gives its caller the socket only when the status
// TLA-conn@10> \* has come, so until then Ruby does nothing with its end but close it.
// TLA-conn@10> \* Ruby has its end of a connection that it accepts once the listener has
// TLA-conn@10> \* sent it.
// TLA-conn@10> RubyMoves == CASE s.phase = "connecting" -> P!Closes(s.p)
// TLA-conn@10>                [] s.phase = "open" -> P!Ruby(s.p)
// TLA-conn@10>                [] OTHER -> {}
// TLA-conn@10> RubyActs == \E p \in RubyMoves : s' = [s EXCEPT !.p = p]
// TLA-conn@10> \* The reads among Ruby's moves, which ToRuby has Ruby go on making.
// TLA-conn@10> RubyReads == s.phase = "open" /\ \E p \in P!Reads(s.p) : s' = [s EXCEPT !.p = p]
// TLA-conn@10> \* Ruby may close the listener while a handshake is under way, and poll
// TLA-conn@10> \* reports that.
// TLA-conn@10> ListenerCloses == /\ s.phase = "listening" /\ s.listens
// TLA-conn@10>                   /\ s' = [s EXCEPT !.listens = FALSE, !.kick = TRUE]
// TLA-conn@10> \* The listener's pair may be full, of other connections that Ruby has
// TLA-conn@10> \* yet to take. When Ruby takes one, the pair has room again, and poll
// TLA-conn@10> \* reports the answer that Ruby then sends.
// TLA-conn@10> RoomGoes == s.phase = "listening" /\ s.listens /\ s.room /\ s' = [s EXCEPT !.room = FALSE]
// TLA-conn@10> RubyAccepts == /\ s.phase = "listening" /\ s.listens /\ ~s.room
// TLA-conn@10>                /\ s' = [s EXCEPT !.room = TRUE, !.kick = TRUE]
// TLA-conn@10> \* A packet is taken in between two passes, and it wakes the loop.
// TLA-conn@10> \* Stack::unlisten removes a socket whose handshake the peer reset, before
// TLA-conn@10> \* step sees it.
// TLA-conn@10> Arrives(k) == [s EXCEPT !.k = k, !.kick = TRUE,
// TLA-conn@10>                         !.phase = IF @ = "listening" /\ s.k.pending /\ k.cut THEN "removed" ELSE @]
// TLA-conn@10> PeerPacket == s.at = "idle" /\ s.phase # "removed" /\ \E k \in K!Packet(s.k) : s' = Arrives(k)
// TLA-conn@10> \* The acknowledgements among the packets, which ToPeer has the peer go
// TLA-conn@10> \* on sending.
// TLA-conn@10> PeerAcks == /\ s.at = "idle" /\ s.phase # "removed"
// TLA-conn@10>             /\ \E k \in K!PeerAcks(s.k) \cup K!PeerAcksFin(s.k) : s' = Arrives(k)
// TLA-conn@10> PeerSilent == s.phase # "removed" /\ \E k \in K!Silence(s.k) : s' = [s EXCEPT !.k = k]
// TLA-conn@10> \* Time passes. A tick or a timer of smoltcp turns the loop, and the
// TLA-conn@10> \* thread reads the clock then, so each of these steps wakes the loop.
// TLA-conn@10> \* The timeout of a socket takes effect between two passes. It does not
// TLA-conn@10> \* come to a socket whose handshake is not over, because step gives the
// TLA-conn@10> \* handshake up sooner. It does come to a connection whose handshake is
// TLA-conn@10> \* over, and that waits for its listener to have room.
// TLA-conn@10> TimesOut == /\ s.at = "idle" /\ (s.phase = "open" \/ (s.phase = "listening" /\ ~s.k.pending))
// TLA-conn@10>             /\ \E k \in K!TimesOut(s.k) : s' = [s EXCEPT !.k = k, !.kick = TRUE]
// TLA-conn@10> Forgets == /\ s.at = "idle" /\ s.phase = "open"
// TLA-conn@10>            /\ \E k \in K!Forgets(s.k) : s' = [s EXCEPT !.k = k, !.kick = TRUE]
// TLA-conn@10> \* A handshake is old when the peer has not finished it for SYN_WAIT. The
// TLA-conn@10> \* model takes such a peer for one that is silent for good, as it does
// TLA-conn@10> \* for the timeout of a socket.
// TLA-conn@10> Ages == /\ ~s.old /\ s.phase \in Early /\ s.k.pending /\ s.k.gone
// TLA-conn@10>         /\ s' = [s EXCEPT !.old = TRUE, !.kick = TRUE]
// TLA-conn@10> Late == /\ s.phase = "open"
// TLA-conn@10>         /\ \/ s.left = "yes" /\ s' = [s EXCEPT !.left = "late", !.kick = TRUE]
// TLA-conn@10>            \/ s.wait = "yes" /\ s' = [s EXCEPT !.wait = "late", !.kick = TRUE]

/// What has become of a handshake.
#[derive(Debug, PartialEq)]
enum Shake {
    /// The peer has yet to finish it.
    Wait,
    /// The connection is established.
    Done,
    /// The peer reset it.
    Refused,
    /// The peer has not finished it in SYN_WAIT.
    TimedOut,
    /// Ruby has left.
    Abandoned,
}

// TLA-conn> \* shake says what has become of a handshake. Ruby has left a connection
// TLA-conn> \* that it makes when it has closed its end of the pair, and one that a
// TLA-conn> \* peer makes when it has closed the listener.
// TLA-conn> Shake(t) ==
// TLA-conn>   IF (t.phase = "connecting" /\ P!HungUp(t.p)) \/ (t.phase = "listening" /\ ~t.listens) THEN "abandoned"
// TLA-conn>   ELSE IF K!Opening(t.k) = "done" \/ (Fault = "greets early" /\ K!Opening(t.k) = "pending") THEN "done"
// TLA-conn>   ELSE IF K!Opening(t.k) = "failed" /\ Fault # "keeps a failure" THEN "refused"
// TLA-conn>   ELSE IF t.old /\ Fault # "waits for ever" THEN "timedout"
// TLA-conn>   ELSE "wait"
/// Says what has become of a handshake. `left` is whether Ruby has left,
/// and `old` is whether the handshake has had SYN_WAIT.
fn shake(left: bool, opening: Opening, old: bool) -> Shake {
    match opening {
        _ if left => Shake::Abandoned,
        Opening::Done => Shake::Done,
        // Only a reset from the peer closes a socket so soon. smoltcp's
        // timeout closes a socket too, but not one that is given up
        // sooner.
        Opening::Failed => Shake::Refused,
        Opening::Pending if old => Shake::TimedOut,
        // The peer answers a SYN with a bare SYN if it was connecting to
        // us at the same moment, and the handshake is not over.
        Opening::Pending => Shake::Wait,
    }
}

// TLA-conn> \* step, for a connection whose handshake is not over. Ruby is told of a
// TLA-conn> \* connection once, when its handshake is over: with the status of one
// TLA-conn> \* that it makes, or with the descriptor of one that it accepts. The pair
// TLA-conn> \* of the listener may have no room for a descriptor. The connection then
// TLA-conn> \* waits, and step offers it again at a later pass. A connection that
// TLA-conn> \* becomes open is carried in the same pass. The pair takes the status
// TLA-conn> \* where it would take a write, so it refuses it once Ruby has begun to
// TLA-conn> \* close its end. A connection that Ruby cannot be told of is not kept.
// TLA-conn> Begin(t) ==
// TLA-conn>   LET told(status) == [t EXCEPT !.said = IF t.phase = "connecting" /\ P!Says(t.p) THEN status ELSE @]
// TLA-conn>       full == t.phase = "listening" /\ ~t.room
// TLA-conn>       deaf == t.phase = "connecting" /\ ~P!Says(t.p)
// TLA-conn>   IN CASE Shake(t) = "done" /\ ~full /\ ~deaf ->
// TLA-conn>               [t EXCEPT !.said = "ok", !.phase = "open", !.old = FALSE, !.at = "take"]
// TLA-conn>        [] Shake(t) = "done" /\ deaf -> Abort(t)
// TLA-conn>        [] Shake(t) = "done" /\ full -> IF Fault = "resets for room" THEN Abort(t) ELSE Rest(t)
// TLA-conn>        [] Shake(t) = "refused" -> Close(told("refused"))
// TLA-conn>        [] Shake(t) = "timedout" -> Abort(told("timedout"))
// TLA-conn>        [] Shake(t) = "abandoned" -> Abort(t)
// TLA-conn>        [] OTHER -> Rest(t)
/// What step does with a connection whose handshake is not over.
enum Begun {
    /// The connection waits as it is.
    Waits,
    /// The connection is open, and Ruby has been told of it.
    Opens,
    /// The connection is over for Ruby, and the pass ends so.
    Ends(Fate),
}

/// Says what becomes of a connection that Ruby makes, whose handshake is
/// not over, and tells Ruby when the attempt is over. `old` is whether
/// the handshake has had SYN_WAIT.
fn greet(pair: &impl PairCalls, opening: Opening, old: bool) -> Begun {
    // Ruby has left if it gave up waiting, and closed its end. A tunnel
    // that is closing has shut the pair down, which is the same to our
    // end.
    match shake(pair.hangup() != Hangup::No, opening, old) {
        Shake::Wait => Begun::Waits,
        // Ruby reads the status, or the end of the pair if the status
        // could not be sent. So a connection that Ruby cannot be told of
        // is not kept.
        Shake::Done if pair.say(status::OK) => Begun::Opens,
        Shake::Done => Begun::Ends(Fate::Abort),
        Shake::Refused => {
            pair.say(status::REFUSED);
            Begun::Ends(Fate::Close)
        }
        Shake::TimedOut => {
            pair.say(status::TIMED_OUT);
            Begun::Ends(Fate::Abort)
        }
        Shake::Abandoned => Begun::Ends(Fate::Abort),
    }
}

/// Says what becomes of a connection that a peer makes, whose handshake
/// is not over, from what shake says of it. `send` hands the connection
/// to Ruby on the pair of its listener, and says what became of it.
fn admit(shook: Shake, send: impl FnOnce() -> Sent) -> Begun {
    match shook {
        Shake::Wait => Begun::Waits,
        Shake::Done => match send() {
            Sent::Ok => Begun::Opens,
            // The listener's pair has no room. The connection waits as it
            // is, and is offered again at a later turn with a pair that is
            // made then. Ruby makes room when it takes a connection, and
            // poll reports the answer that it then sends.
            Sent::Full => Begun::Waits,
            // Ruby closed the listener a moment ago.
            Sent::Gone => Begun::Ends(Fate::Abort),
        },
        // The peer finished the handshake, and reset the connection at
        // once.
        Shake::Refused => Begun::Ends(Fate::Close),
        Shake::TimedOut | Shake::Abandoned => Begun::Ends(Fate::Abort),
    }
}

/// Moves one connection as far as it will go, through each phase that it
/// can leave now, and returns the phase that it is then in. `ctl` is the
/// pair of the listener that a connection in Phase::Listening waits for,
/// and there is none if Ruby has closed that listener. A tunnel that is
/// closing gives the book of its resets.
pub fn step(
    mut phase: Phase,
    s: &mut Socket,
    mut ctl: Option<&mut Ctl>,
    now: Duration,
    book: Option<&mut Resets>,
) -> Phase {
    let closing = book.is_some();
    let fate = loop {
        phase = match phase {
            // sweep removes it.
            Phase::Dead => return phase,
            Phase::Connecting { pair, since } => match greet(&pair, Sock::opening(s), now - since >= SYN_WAIT) {
                Begun::Waits => return Phase::Connecting { pair, since },
                Begun::Opens => Phase::open(pair),
                Begun::Ends(fate) => break fate,
            },
            Phase::Listening { since, .. } => {
                let shook = shake(ctl.is_none(), Sock::opening(s), now - since >= SYN_WAIT);
                let mut ours = None;
                let send = || {
                    // The system may have no descriptors to spare. Such a
                    // connection is not kept, as one whose listener Ruby
                    // closed is not.
                    let Ok((mine, theirs)) = sys::socketpair(libc::SOCK_STREAM) else { return Sent::Gone };
                    let (Some(from), Some(ctl)) = (Sock::peer(s), ctl.as_deref_mut()) else { return Sent::Gone };
                    ours = Some(mine);
                    ctl.send(&format!("{} {}", from.addr, from.port), &theirs)
                };
                match admit(shook, send) {
                    Begun::Waits => return phase,
                    Begun::Opens => Phase::open(Pair::new(ours.expect("a connection that Ruby is sent has a pair"))),
                    Begun::Ends(fate) => break fate,
                }
            }
            Phase::Open(mut open) => {
                let Open { pair, left, wait, tail } = &mut open;
                // The socket's contract has the tail, and carry has the
                // rest.
                match carry(pair, &mut Sock::new(s, tail), left, wait, now, closing) {
                    Fate::Rest => return Phase::Open(open),
                    over => break over,
                }
            }
        };
    };
    // The connection is over for Ruby, and our end of the pair is closed
    // with the phase that held it. The socket has a reset or a last ACK
    // to send, and stays until it has sent it. A tunnel that is closing
    // stops soon after, and resets as it does at the end of the linger.
    match (fate, book) {
        (Fate::Abort, Some(book)) => Sock::reset(s, now, book),
        (Fate::Abort, None) => Sock::abort(s),
        _ => {}
    }
    Phase::Dead
}

// The stack's loop does three things to a connection outside a pass, which
// the functions below decide. Each is beside its line of the model, and the
// lines of the steps that use them are in tcp.rs.
//
// TLA-conn> \* orphan leaves the pair of a connection as Ruby leaves one that it
// TLA-conn> \* closes. A connection that waits for its listener has no pair yet.
// TLA-conn> Forsaken(t) == IF t.phase \in {"connecting", "open"} /\ Fault # "closes quietly" THEN P!Shut(t.p) ELSE t.p
/// Leaves a connection as it would be if Ruby had closed its end, which is
/// what Stack::orphan does to each connection when the tunnel is closing.
/// To our end, the pair is then what a pair is whose other end Ruby has
/// closed.
pub fn forsake<P: PairCalls>(phase: &mut Phase<P>) {
    if let Phase::Connecting { pair, .. } | Phase::Open(Open { pair, .. }) = phase {
        pair.shut();
    }
}

// TLA-conn> \* abort resets the socket of a connection that has not ended, and the
// TLA-conn> \* connection is dead. That of a dead connection has its reset or its last
// TLA-conn> \* ACK to send, or has sent it.
// TLA-conn> Aborted(t) == IF t.phase = "dead" THEN t.k ELSE K!Resets(t.k)
/// Has `reset` reset the socket of a connection that has not ended, which
/// is what Stack::abort does to each connection when the linger is over.
/// The connection is then dead, and our end of its pair is closed.
pub fn finish<P>(phase: &mut Phase<P>, reset: impl FnOnce()) {
    if !matches!(phase, Phase::Dead) {
        reset();
        *phase = Phase::Dead;
    }
}

// TLA-conn> \* sweep removes a dead connection when its socket has sent what it owed.
// TLA-conn> Swept(t) == t.phase = "dead" /\ ~K!Owes(t.k)
/// Says whether Stack::sweep removes a connection: it is dead, and its
/// socket owes the peer nothing. `owes` says whether the socket owes the
/// peer a packet, and is asked only of a dead connection.
pub fn swept<P>(phase: &Phase<P>, owes: impl FnOnce() -> bool) -> bool {
    matches!(phase, Phase::Dead) && !owes()
}

// TLA-conn> \* A pass of carry is four steps, and each makes one kind of call on the
// TLA-conn> \* pair. Ruby may act between two calls.
/// Moves bytes each way for an open connection, passes on the end of
/// each direction, and says how the pass ends. `left` and `wait` are
/// those of Open. A pass is four steps, which the model has by the same
/// names. Neither carry nor a step asks anything of the pair and of the
/// socket but through their calls, so a test can give them the pair and
/// the socket of the model.
fn carry(
    pair: &mut impl PairCalls,
    s: &mut impl SockCalls,
    left: &mut Option<Duration>,
    wait: &mut Option<Duration>,
    now: Duration,
    closing: bool,
) -> Fate {
    if let Some(over) = take(pair, s) {
        return over;
    }
    give(pair, s);
    end(pair, s);
    judge(pair, s, left, wait, now, closing)
}

// TLA-conn> \* The first step takes what Ruby wrote. One read moves as many bytes as
// TLA-conn> \* the socket has room for, and the step comes again until a read moves
// TLA-conn> \* none. If the stream to the peer has ended and Ruby has not ended its
// TLA-conn> \* own, the peer cut the connection, and the step stops what Ruby writes.
// TLA-conn> \* Our FIN follows what Ruby wrote, and it waits until the peer has
// TLA-conn> \* acknowledged all of that.
// TLA-conn> Fin(t) == IF t.k.up = "open" /\ t.p.done /\ (K!AllAcked(t.k) \/ Fault = "early fin")
// TLA-conn>           THEN [t EXCEPT !.k = K!End(@)] ELSE t
// TLA-conn> Onward(t) == [Fin(t) EXCEPT !.at = "give"]
// TLA-conn> Take(t) ==
// TLA-conn>   IF ~t.p.done /\ t.k.up # "open" /\ Fault # "writes on" THEN Onward([t EXCEPT !.p = P!Stop(@)])
// TLA-conn>   ELSE IF t.p.done \/ ~K!HasRoom(t.k) THEN Onward(t)
// TLA-conn>   ELSE LET n == Min(t.p.fromRuby, K!Room(t.k))
// TLA-conn>            u == [t EXCEPT !.p = P!Took(@, n), !.k = K!Filled(@, n)]
// TLA-conn>        IN CASE P!Read(t.p) = "bytes" -> u
// TLA-conn>             [] P!Read(t.p) = "reset" -> Abort(u)
// TLA-conn>             [] OTHER -> Onward(u)
/// Takes what Ruby wrote, for as much as the socket has room, and ends
/// the stream to the peer when Ruby has ended its own. It says how the
/// pass ends if the pass ends here.
fn take(pair: &mut impl PairCalls, s: &mut impl SockCalls) -> Option<Fate> {
    if !pair.done() && s.up() != Up::Open {
        // Nothing that Ruby writes from now on can be sent. A write by
        // Ruby then fails, as a write to a TCP socket does once it is
        // reset.
        pair.stop();
    }
    while !pair.done() && s.has_room() {
        match s.fill(|buf| pair.read(buf)) {
            Some(Took::Bytes(_)) => {}
            // The peer sent the bytes that Ruby left unread, and it is
            // reset, as a TCP socket of the kernel resets it when it is
            // closed with bytes unread.
            Some(Took::Reset) => return Some(Fate::Abort),
            Some(Took::End | Took::Nothing) | None => break,
        }
    }
    if s.up() == Up::Open && pair.done() && s.all_acknowledged() {
        s.end();
    }
    None
}

// TLA-conn> \* The second step gives Ruby what the socket holds, for as much as the
// TLA-conn> \* pair has room. When the pair refuses a write, the socket keeps what it
// TLA-conn> \* holds, and carry writes no more.
// TLA-conn> Give(t) ==
// TLA-conn>   IF t.p.deaf \/ ~K!Holds(t.k) THEN [t EXCEPT !.at = "end"]
// TLA-conn>   ELSE LET n == Min(t.k.rx, P!Room(t.p))
// TLA-conn>            lost == IF Fault = "drops" /\ P!Write(t.p) = "refused" THEN t.k.rx ELSE 0
// TLA-conn>            u == [t EXCEPT !.p = P!Gave(@, n), !.k = K!Drained(@, n + lost)]
// TLA-conn>        IN IF P!Write(t.p) = "bytes" THEN u ELSE [u EXCEPT !.at = "end"]
/// Gives Ruby what the socket holds, for as much as the pair has room.
/// The socket keeps what the pair refuses. A TCP socket of the kernel
/// keeps such bytes too, and the peer is held once the socket is full.
/// Nothing is dropped while the connection lasts.
fn give(pair: &mut impl PairCalls, s: &mut impl SockCalls) {
    while !pair.deaf() && s.holds() {
        if !matches!(s.drain(|buf| pair.write(buf)), Some(Gave::Bytes(_))) {
            break;
        }
    }
}

// TLA-conn> \* The third step ends what Ruby reads, when the peer has ended its
// TLA-conn> \* stream and Ruby has been given all of it.
// TLA-conn> End(t) == IF ~t.p.told /\ ~t.k.down /\ ~K!Holds(t.k)
// TLA-conn>           THEN [t EXCEPT !.p = P!End(@), !.at = "judge"]
// TLA-conn>           ELSE [t EXCEPT !.at = "judge"]
/// Ends what Ruby reads, when the peer has ended its stream and Ruby has
/// been given all of it.
fn end(pair: &mut impl PairCalls, s: &impl SockCalls) {
    if !pair.told() && !s.down_open() && !s.holds() {
        pair.end();
    }
}

// TLA-conn> \* The last step asks poll whether Ruby has left, and decides what becomes
// TLA-conn> \* of the connection. The two times of a connection that Ruby has left
// TLA-conn> \* begin here.
// TLA-conn> Judge(t) ==
// TLA-conn>   LET u == [t EXCEPT !.left = IF @ = "no" /\ P!HungUp(t.p) THEN "yes" ELSE @]
// TLA-conn>       acked == u.left # "no" /\ u.k.up = "ended" /\ u.k.down
// TLA-conn>       v == [u EXCEPT !.wait = IF @ = "no" /\ acked THEN "yes" ELSE @]
// TLA-conn>   IN  IF t.left = "no" /\ P!HungUp(t.p) /\ P!Unread(t.p) THEN Abort(t)
// TLA-conn>       ELSE IF v.k.up = "ended" /\ ~v.k.down /\ (v.p.told \/ Fault = "early close") THEN Close(v)
// TLA-conn>       ELSE IF v.left # "no" /\ K!Holds(v.k) /\ Fault # "keeps unread" THEN Abort(v)
// TLA-conn>       ELSE IF v.k.up = "ended" /\ v.k.down /\ (v.closing \/ v.wait = "late") THEN Abort(v)
// TLA-conn>       ELSE IF v.left = "late" /\ Fault # "no deadline" THEN Abort(v)
// TLA-conn>       ELSE Rest(v)
/// Asks poll whether Ruby has left, and decides what becomes of the
/// connection. The two times of a connection that Ruby has left begin
/// here.
fn judge(
    pair: &impl PairCalls,
    s: &impl SockCalls,
    left: &mut Option<Duration>,
    wait: &mut Option<Duration>,
    now: Duration,
    closing: bool,
) -> Fate {
    if left.is_none() {
        match pair.hangup() {
            Hangup::No => {}
            Hangup::Yes => *left = Some(now),
            // The peer sent those bytes too, and it is reset for them,
            // unless both streams have ended, as Sock::abort says.
            Hangup::Unread => return Fate::Abort,
        }
    }
    // The peer's time to end its stream begins when Ruby has left and the
    // peer has acknowledged our FIN, whichever comes later.
    if wait.is_none() && left.is_some() && s.up() == Up::Ended && s.down_open() {
        *wait = Some(now);
    }
    // An orphan is a connection that nobody is left to use on Ruby's side.
    let orphaned = left.map(|since| now - since);
    let waited = wait.map(|since| now - since);
    match (s.up(), s.down_open()) {
        // Each stream has ended, and each end has been told.
        (Up::Ended, false) if pair.told() => Fate::Close,
        // Ruby has left, and the socket holds bytes that it did not take.
        // The peer is reset, as it is for bytes that Ruby left unread in
        // the pair, unless both streams have ended, as Sock::abort says.
        _ if left.is_some() && s.holds() => Fate::Abort,
        // The peer has all that Ruby wrote, and is given a while to end
        // its stream too. What it sends in that time is reset above, for
        // want of anyone to read it. A tunnel that is closing does not
        // wait.
        (Up::Ended, true) if closing || waited.is_some_and(|age| age >= FIN_WAIT) => Fate::Abort,
        // TCP waits for as long as the peer answers, and a peer may hold
        // its window shut for ever, or take a byte at a time. An orphan is
        // not kept that long: it has as long as a silent peer is given.
        _ if orphaned.is_some_and(|age| age >= TCP_TIMEOUT) => Fate::Abort,
        _ => Fate::Rest,
    }
}

// TLA-conn> \* asks. The pair is read while the socket has room, and written while
// TLA-conn> \* the socket holds bytes that the pair has not refused. A descriptor with
// TLA-conn> \* neither asked of it is watched for a hangup, until the hangup has been
// TLA-conn> \* seen.
// TLA-conn> AskIn(t) == ~t.p.done /\ K!HasRoom(t.k) /\ Fault # "reads unasked"
// TLA-conn> AskOut(t) == K!Holds(t.k) /\ (~t.p.deaf \/ Fault = "deaf asks") /\ Fault # "writes unasked"
// TLA-conn> Watched(t) == \/ AskIn(t) \/ AskOut(t)
// TLA-conn>               \/ t.left = "no" /\ Fault # "hangup unwatched"
// TLA-conn>               \/ Fault = "hangup always watched"
/// Says which events poll is to be asked about for the pair of an open
/// connection, or says nothing if poll is not to watch the pair. `room`
/// and `holds` are what Sock::asks says of the socket, and `left` is
/// whether poll has reported a hangup.
fn asks(pair: &impl PairCalls, room: bool, holds: bool, left: bool) -> Option<libc::c_short> {
    // The pair is read while the socket has room, and written while the
    // socket has bytes for Ruby, unless the pair has refused them.
    let read = if !pair.done() && room { libc::POLLIN } else { 0 };
    let write = if holds && !pair.deaf() { libc::POLLOUT } else { 0 };
    // poll reports a hangup whether asked or not. So a descriptor with
    // no events asked of it is watched for Ruby closing its end, and for
    // nothing else. Once the hangup has been seen, poll would return for
    // it for ever.
    (read | write != 0 || !left).then_some(read | write)
}

impl Phase {
    // TLA-conn> \* FdReady says whether poll returns for the descriptor. It reports a
    // TLA-conn> \* hangup, and bytes that Ruby left unread, whatever it is asked. A
    // TLA-conn> \* connection that Ruby makes is watched for Ruby giving it up.
    // TLA-conn> FdReady(t) == CASE t.phase = "open" -> /\ Watched(t)
    // TLA-conn>                                        /\ \/ AskIn(t) /\ P!Readable(t.p)
    // TLA-conn>                                           \/ AskOut(t) /\ P!Writable(t.p)
    // TLA-conn>                                           \/ P!HungUp(t.p) \/ P!Unread(t.p)
    // TLA-conn>                 [] t.phase = "connecting" -> P!HungUp(t.p)
    // TLA-conn>                 [] OTHER -> FALSE
    /// Returns what poll is to watch for a connection in this phase: our
    /// end of its pair, and the events to ask about. A phase that has no
    /// pair has nothing to watch. `socket_asks` says what Sock::asks says
    /// of the connection's socket, given its tail, and only the arm of an
    /// open connection calls it.
    pub fn watch(&self, socket_asks: impl FnOnce(&VecDeque<u8>) -> (bool, bool)) -> Option<libc::pollfd> {
        let (pair, events) = match self {
            Phase::Listening { .. } | Phase::Dead => return None,
            // Ruby may write before it has the status, and nothing reads
            // that yet. So poll is not asked whether there is anything to
            // read, for which it would return for ever.
            Phase::Connecting { pair, .. } => (pair, 0),
            Phase::Open(Open { pair, left, tail, .. }) => {
                let (room, holds) = socket_asks(tail);
                (pair, asks(pair, room, holds, left.is_some())?)
            }
        };
        Some(libc::pollfd { fd: pair.raw(), events, revents: 0 })
    }
}

// TLA-conn@60> StepAt(t) == CASE t.at = "begin" -> Begin(t) [] t.at = "take" -> Take(t) [] t.at = "give" -> Give(t)
// TLA-conn@60>                [] t.at = "end" -> End(t) [] t.at = "judge" -> Judge(t)
// TLA-conn@60> First(t) == IF t.phase = "open" THEN "take" ELSE "begin"
// TLA-conn@60> \* A whole pass, as it goes when Ruby does nothing meanwhile.
// TLA-conn@60> RECURSIVE Run(_)
// TLA-conn@60> Run(t) == IF t.at = "idle" THEN t ELSE Run(StepAt(t))
// TLA-conn@60> Pass(t) == Run([t EXCEPT !.at = First(t)])
//
// TLA-conn@90> Loop == Wake \/ Step \/ Dispatch \/ Sweep
// TLA-conn@90> Clock == Ages \/ Late
// TLA-conn@90> Timers == TimesOut \/ Forgets \/ Finish
// TLA-conn@90> Next == \/ RubyActs \/ ListenerCloses \/ RoomGoes \/ RubyAccepts \/ PeerPacket \/ PeerSilent
// TLA-conn@90>         \/ Orphan \/ Timers \/ Clock \/ Loop \/ Turn
// TLA-conn@90> \* The loop and the clock run when they can. A timer of smoltcp takes
// TLA-conn@90> \* effect between two passes, and it does in the end, however often the
// TLA-conn@90> \* loop turns. Ruby and the peer owe nothing: each may stop at any point
// TLA-conn@90> \* and never move again.
// TLA-conn@90> Spec == Init /\ [][Next]_s /\ WF_s(Loop) /\ WF_s(Clock) /\ SF_s(Timers)
// TLA-conn@90>
// TLA-conn@90> \* A socket is not removed while it owes the peer a reset or an ACK.
// TLA-conn@90> RemovedClean == s.phase = "removed" => ~K!Owes(s.k)
// TLA-conn@90> \* Both streams of a dead connection's socket have ended.
// TLA-conn@90> DeadEnds == s.phase = "dead" => s.k.up = "ended" /\ ~s.k.down
// TLA-conn@90> \* carry passes on the end of the peer's stream only when Ruby has been
// TLA-conn@90> \* given all that the peer sent.
// TLA-conn@90> NoneWithheld == s.p.told => s.k.rx = 0
// TLA-conn@90> \* The socket has nothing left to send when its FIN is queued. smoltcp
// TLA-conn@90> \* does not send a FIN well behind data that a shut window holds back.
// TLA-conn@90> FinIsBare == s.k.up = "ending" => s.k.tx = 0
// TLA-conn@90> \* When poll would wait, a pass would change nothing. So no connection
// TLA-conn@90> \* waits for the tick but for a time of its own. One thing does wait for
// TLA-conn@90> \* the next turn: poll reports later than a write would find it that the
// TLA-conn@90> \* pair takes bytes, and it does not report that the pair refuses them.
// TLA-conn@90> Asleep(t) == t.phase \in Live /\ t.at = "idle" /\ ~t.kick /\ ~FdReady(t)
// TLA-conn@90> NoMissedWake == Asleep(s) => Pass(s) = s \/ (s.phase = "open" /\ AskOut(s) /\ P!Write(s.p) # "full")
// TLA-conn@90> \* When poll returns for the descriptor, a pass changes something. So the
// TLA-conn@90> \* loop does not spin on the descriptor.
// TLA-conn@90> NoSpin == s.phase \in Live /\ s.at = "idle" /\ FdReady(s) => Pass(s) # s
// TLA-conn@90> \* A connection that is cut does not rest while Ruby may write to it. A
// TLA-conn@90> \* write by Ruby fails, as a write to a TCP socket does once it is reset.
// TLA-conn@90> CutStops == Asleep(s) /\ s.phase = "open" /\ s.k.cut => s.p.fromShut
// TLA-conn@90> \* Nor does a connection rest while Ruby has left and the socket holds
// TLA-conn@90> \* bytes for it. The connection is cut, and the peer reset for them, as a
// TLA-conn@90> \* TCP socket of the kernel resets it when it is closed with bytes unread.
// TLA-conn@90> \* Neither resets a peer once both streams have ended.
// TLA-conn@90> NoneOrphaned == Asleep(s) /\ s.phase = "open" /\ s.left # "no" => ~K!Holds(s.k)
// TLA-conn@90> \* Nor does it rest in a handshake that has failed. The pass that finds
// TLA-conn@90> \* the failure ends the connection, and does not leave that to the time
// TLA-conn@90> \* that a handshake has.
// TLA-conn@90> FailureEnds == Asleep(s) /\ s.phase \in Early => K!Opening(s.k) # "failed"
// TLA-conn@90> \* An open connection is one whose handshake is over, and Ruby has been
// TLA-conn@90> \* told so. Ruby is told of nothing else before the attempt is over, and
// TLA-conn@90> \* is told once.
// TLA-conn@90> OpenIsGreeted == s.phase = "open" => ~s.k.pending /\ s.said = "ok"
// TLA-conn@90> SaidAtTheEnd == /\ s.phase \in Early => s.said = "none"
// TLA-conn@90>                 /\ s.said \in {"refused", "timedout"} => s.phase \in {"dead", "removed"}
// TLA-conn@90> SaidOnce == [][s.said # "none" => s'.said = s.said]_s
// TLA-conn@90> \* What the promise sees of this model. Ruby has left when no more can go
// TLA-conn@90> \* either way through the pair, or once it has begun to close its end, or
// TLA-conn@90> \* when it has closed the listener of a connection that it was not sent. It
// TLA-conn@90> \* is owed no time for a connection that is not open yet, nor once the
// TLA-conn@90> \* tunnel closes.
// TLA-conn@90> Seen == [down |-> [src |-> IF s.phase \in Live THEN s.k.rx ELSE 0, dst |-> s.p.forRuby,
// TLA-conn@90>                    open |-> s.phase \in Live /\ ~s.p.told, done |-> ~s.k.down],
// TLA-conn@90>          up |-> [src |-> s.p.fromRuby, dst |-> IF s.phase \in Live THEN s.k.tx ELSE 0,
// TLA-conn@90>                  open |-> s.phase \in Live /\ s.k.up = "open", done |-> s.p.done],
// TLA-conn@90>          cut |-> s.k.cut, gone |-> s.k.gone,
// TLA-conn@90>          left |-> P!HungUp(s.p) \/ s.p.gone # "no" \/ ~s.listens,
// TLA-conn@90>          late |-> s.closing \/ s.left = "late" \/ s.wait = "late" \/ s.phase \in Early,
// TLA-conn@90>          unread |-> K!Holds(s.k) \/ P!Unread(s.p)]
// TLA-conn@90> Promise == INSTANCE stream
// TLA-conn@90> \* Every step of this model is a step that the promise allows.
// TLA-conn@90> Kept == [][Promise!Step(Seen, Seen')]_s
// TLA-conn@90> \* A dead connection's socket goes, whether or not Ruby ever closes its end.
// TLA-conn@90> DeadGoes == s.phase = "dead" ~> s.phase = "removed"
// TLA-conn@90> \* If a peer is silent for good, both streams of its socket end, or it goes.
// TLA-conn@90> SilenceEnds == s.k.gone ~> (s.k.up = "ended" /\ ~s.k.down) \/ s.phase = "removed"
// TLA-conn@90> \* Once Ruby has closed its end, the connection is let go, whatever the
// TLA-conn@90> \* peer does or fails to do.
// TLA-conn@90> LetGo == s.p.gone = "yes" ~> s.phase = "removed"
// TLA-conn@90> \* An attempt that failed leaves no socket, and neither does one whose
// TLA-conn@90> \* listener Ruby closed before it was open.
// TLA-conn@90> NotBegun == s.phase \in Early /\ (s.k.cut \/ ~s.listens) ~> s.phase = "removed"
// TLA-conn@90> \* A handshake that the peer leaves unfinished is given up, whichever
// TLA-conn@90> \* side began it.
// TLA-conn@90> Shaken == s.phase \in Early /\ s.k.pending /\ s.k.gone ~> ~(s.phase \in Early /\ s.k.pending)
// TLA-conn@90> \* Ruby has its answer when the handshake of a connection that it makes
// TLA-conn@90> \* is over, unless it left first. A connection that a peer makes may wait
// TLA-conn@90> \* for room in the listener's pair, which is for Ruby to make.
// TLA-conn@90> Answered == s.phase = "connecting" /\ ~s.k.pending ~> s.phase # "connecting"
// TLA-conn@90> \* If Ruby keeps reading, it is given what the socket holds, and then the
// TLA-conn@90> \* end of the peer's stream, unless the connection ends or the pair
// TLA-conn@90> \* refuses.
// TLA-conn@90> ToRuby == WF_s(RubyReads) =>
// TLA-conn@90>             (s.phase = "open" /\ (K!Holds(s.k) \/ ~s.k.down)
// TLA-conn@90>                ~> \/ ~K!Holds(s.k) /\ (s.k.down \/ s.p.told)
// TLA-conn@90>                   \/ s.phase # "open" \/ P!Write(s.p) = "refused")
// TLA-conn@90> \* If the peer keeps acknowledging, it is sent what Ruby wrote, and then
// TLA-conn@90> \* our FIN, unless the connection ends or the peer is gone.
// TLA-conn@90> ToPeer == SF_s(PeerAcks) =>
// TLA-conn@90>             (s.phase = "open" /\ (s.p.fromRuby > 0 \/ s.k.tx > 0 \/ s.p.fromShut)
// TLA-conn@90>                ~> \/ s.p.fromRuby = 0 /\ s.k.tx = 0 /\ (~s.p.fromShut \/ s.k.up = "ended")
// TLA-conn@90>                   \/ s.phase # "open" \/ s.k.gone \/ s.k.cut)
// TLA-conn@90> \* CleanEof says that Ruby reads the end of the stream only when the peer
// TLA-conn@90> \* ended it. It does not hold: a reset ends the stream too. Ruby then
// TLA-conn@90> \* reads the end, or ECONNRESET if the pair still held bytes that it had
// TLA-conn@90> \* written.
// TLA-conn@90> CleanEof == s.p.told /\ s.p.gone = "no" => s.k.fin
//
// The buffers of the model hold a byte each, so each is either empty or
// full.
//
// TLA-conn.cfg> SPECIFICATION Spec
// TLA-conn.cfg> CONSTANTS Budget = 2
// TLA-conn.cfg>   TxCap = 1
// TLA-conn.cfg>   RxCap = 1
// TLA-conn.cfg>   PairCap = 1
// TLA-conn.cfg>   Fault = "none"
// TLA-conn.cfg> INVARIANTS RemovedClean DeadEnds NoneWithheld FinIsBare
// TLA-conn.cfg>   NoMissedWake NoSpin CutStops NoneOrphaned FailureEnds OpenIsGreeted SaidAtTheEnd
// TLA-conn.cfg> PROPERTIES SaidOnce Kept DeadGoes SilenceEnds LetGo NotBegun Shaken Answered ToRuby ToPeer
// TLA-conn.cfg> CHECK_DEADLOCK FALSE
//
// A pair that holds two bytes can be half full. poll then reports no room
// for a write that would find some.
//
// TLA-conn.cfg/half> PairCap = 2
//
// With room for two bytes in every buffer, and a third byte to write, the
// model is some four times as large, and TLC would take long over the
// properties that say what happens in the end. This variant checks the
// others.
//
// TLA-conn.cfg/roomy> Budget = 3
// TLA-conn.cfg/roomy> TxCap = 2
// TLA-conn.cfg/roomy> RxCap = 2
// TLA-conn.cfg/roomy> PairCap = 2
// TLA-conn.cfg/roomy> PROPERTIES SaidOnce Kept
//
// A large variant has the same room, and checks every property:
//
// TLA-conn.large/roomy-in-the-end> Budget = 3
// TLA-conn.large/roomy-in-the-end> TxCap = 2
// TLA-conn.large/roomy-in-the-end> RxCap = 2
// TLA-conn.large/roomy-in-the-end> PairCap = 2
//
// Each of these variants has a fault that the code avoids, and the model
// finds each. A socket is removed as soon as Ruby's part is over:
//
// TLA-conn.cfg/remove-at-once!RemovedClean> Fault = "remove at once"
//
// A dead socket is kept until every socket has sent all that it has to
// send. The model has one connection. The others may have more to send in
// every turn than a turn sends, and the sweep then never comes:
//
// TLA-conn.cfg/waits-for-the-others!DeadGoes> Fault = "waits for the others"
//
// Ruby is told of a connection before its handshake is over:
//
// TLA-conn.cfg/greets-early!OpenIsGreeted> Fault = "greets early"
//
// step does not give up a handshake that the peer never finishes:
//
// TLA-conn.cfg/waits-for-ever!Shaken> Fault = "waits for ever"
//
// A connection that finds the listener's pair full is reset:
//
// TLA-conn.cfg/resets-for-room!Kept> Fault = "resets for room"
//
// A socket is kept when its handshake has failed:
//
// TLA-conn.cfg/keeps-a-failure!FailureEnds> Fault = "keeps a failure"
//
// poll is not asked about a descriptor that is neither read nor written:
//
// TLA-conn.cfg/hangup-unwatched!NoMissedWake> Fault = "hangup unwatched"
//
// poll is asked about a hangup that it has already reported:
//
// TLA-conn.cfg/hangup-always-watched!NoSpin> Fault = "hangup always watched"
//
// poll is asked whether the pair takes bytes that it has refused, and it
// returns for them for ever:
//
// TLA-conn.cfg/deaf-asks!NoSpin> Fault = "deaf asks"
//
// poll is not asked whether Ruby has written, or whether the pair has
// room for what the peer sent:
//
// TLA-conn.cfg/reads-unasked!ToPeer> Fault = "reads unasked"
// TLA-conn.cfg/writes-unasked!ToRuby> Fault = "writes unasked"
//
// A connection that the peer has reset goes on taking what Ruby writes:
//
// TLA-conn.cfg/writes-on!CutStops> Fault = "writes on"
//
// A connection keeps the bytes that the peer sends once Ruby has left:
//
// TLA-conn.cfg/keeps-unread!NoneOrphaned> Fault = "keeps unread"
//
// A tunnel that is closing leaves each pair as it is, and then resets
// connections whose Ruby has not left:
//
// TLA-conn.cfg/closes-quietly!Kept> Fault = "closes quietly"
//
// A connection that Ruby has left has no deadline but the one in
// FIN-WAIT-2:
//
// TLA-conn.cfg/no-deadline!LetGo> Fault = "no deadline"
//
// The socket does not ask a quiet peer to answer:
//
// TLA-conn.cfg/no-keep-alive!Kept> Fault = "no keep-alive"
//
// The socket forgets what it holds for Ruby once both streams have ended:
//
// TLA-conn.cfg/no-tail!Kept> Fault = "no tail"
//
// carry drops what the pair refuses:
//
// TLA-conn.cfg/drops!Kept> Fault = "drops"
//
// A connection is closed when both streams have ended, though Ruby has
// yet to be given the last bytes that the peer sent:
//
// TLA-conn.cfg/early-close!Kept> Fault = "early close"
//
// Our FIN is queued behind data that the peer has yet to take. The
// socket must hold more than a byte for that:
//
// TLA-conn.cfg/early-fin!FinIsBare> Fault = "early fin"
// TLA-conn.cfg/early-fin!FinIsBare> TxCap = 2
//
// The last variant has no fault. It shows a limit of the design, which
// the comment at CleanEof describes.
//
// TLA-conn.cfg/eof-hides-reset!CleanEof>

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sock::Moved;
    use crate::tlc::fields;
    use std::cell::Cell;
    use std::collections::{HashMap, HashSet};

    // The model says what carry does, and this test holds carry to it. For
    // each state of an open connection, the model gives what poll is
    // asked, and the state after a whole pass or after the step that the
    // state is at. `rake conform` has TLC write that for every state that
    // it reaches. The test then gives carry, or the step, a pair and a
    // socket that are the records of the modules "pair" and "sock", in
    // each of those states. For a connection whose handshake is not over,
    // the model gives what shake says and what step then does, and the
    // test asks shake, and then greet or admit.
    //
    // TLA-conn@95> \* tools/tla writes the elements of Passes for a test in conn.rs, which
    // TLA-conn@95> \* holds carry, its four steps and asks to them. Sight is what those can
    // TLA-conn@95> \* see of a state, and what they can change.
    // TLA-conn@95> Sight(t) == [pair |-> [f \in DOMAIN t.p \ {"quota"} |-> t.p[f]],
    // TLA-conn@95>              sock |-> [f \in {"up", "down", "tx", "rx", "cut", "owed"} |-> t.k[f]],
    // TLA-conn@95>              left |-> t.left, wait |-> t.wait, closing |-> t.closing, phase |-> t.phase]
    // TLA-conn@95> \* A step comes again while it moves bytes. Whole is the state when the
    // TLA-conn@95> \* step that a state is at has come for the last time.
    // TLA-conn@95> RECURSIVE Whole(_)
    // TLA-conn@95> Whole(t) == LET u == StepAt(t) IN IF u.at = t.at THEN Whole(u) ELSE u
    // TLA-conn@95> \* For an open connection at rest, Passes has the state after a whole
    // TLA-conn@95> \* pass. For one that is at a step, it has the state after that step,
    // TLA-conn@95> \* which Ruby may have come to by acting between two steps. For a
    // TLA-conn@95> \* connection whose handshake is not over, it has what shake says, and the
    // TLA-conn@95> \* state after Begin. For each, it has whether poll returns for the
    // TLA-conn@95> \* descriptor.
    // TLA-conn@95> Passes == CASE s.phase = "open" ->
    // TLA-conn@95>                  {[at |-> s.at, from |-> Sight(s),
    // TLA-conn@95>                    to |-> Sight(IF s.at = "idle" THEN Pass(s) ELSE Whole(s)),
    // TLA-conn@95>                    asks |-> [read |-> AskIn(s), write |-> AskOut(s), watched |-> Watched(s)],
    // TLA-conn@95>                    ready |-> FdReady(s), caps |-> [pair |-> PairCap, tx |-> TxCap, rx |-> RxCap]]}
    // TLA-conn@95>             [] s.phase \in Early ->
    // TLA-conn@95>                  {[at |-> "shake", from |-> Sight(s), listens |-> s.listens, old |-> s.old,
    // TLA-conn@95>                    opening |-> K!Opening(s.k), shake |-> Shake(s), room |-> s.room,
    // TLA-conn@95>                    to |-> Sight(Begin(s)), said |-> Begin(s).said, ready |-> FdReady(s),
    // TLA-conn@95>                    caps |-> [pair |-> PairCap, tx |-> TxCap, rx |-> RxCap]]}
    // TLA-conn@95>             [] OTHER -> {}
    // TLA-conn@95> \* tools/tla writes the elements of Stack for the tests of what the loop
    // TLA-conn@95> \* does to a connection outside a pass. Each names the act and the phase,
    // TLA-conn@95> \* with what the act sees of the connection and what it leaves. A test
    // TLA-conn@95> \* in conn.rs holds forsake, finish and swept to the lines of orphan,
    // TLA-conn@95> \* finish and sweep. One in tcp.rs holds the stack to the lines of
    // TLA-conn@95> \* dispatch, finish and sweep: the poll of a turn, with the sweep after
    // TLA-conn@95> \* it, abort, with the poll after it, and the sweep. Another holds what
    // TLA-conn@95> \* gives a connection cause for a pass to the lines of wake.
    // TLA-conn@95> PairSight(p) == [f \in DOMAIN p \ {"quota"} |-> p[f]]
    // TLA-conn@95> SockSight(k) == [f \in DOMAIN k \ {"quota"} |-> k[f]]
    // TLA-conn@95> \* Comes holds what may come to a connection that is asleep. Each is
    // TLA-conn@95> \* named by its step, of the model or of the module "pair" or "sock",
    // TLA-conn@95> \* which Ruby and the peer take. The lines of wake are those of the
    // TLA-conn@95> \* steps that wake the connection.
    // TLA-conn@95> ByRuby(by, S) == {[by |-> by, to |-> [s EXCEPT !.p = p]] : p \in S}
    // TLA-conn@95> ByPeer(by, S) == {[by |-> by, to |-> Arrives(k)] : k \in S}
    // TLA-conn@95> Kicked == {"TimesOut", "Ages", "Late", "ListenerCloses", "RubyAccepts", "Orphan"}
    // TLA-conn@95> Comes ==
    // TLA-conn@95>        (IF s.phase = "open"
    // TLA-conn@95>         THEN ByRuby("Writes", P!Writes(s.p)) \cup ByRuby("Reads", P!Reads(s.p)) \cup ByRuby("Shuts", P!Shuts(s.p))
    // TLA-conn@95>         ELSE {})
    // TLA-conn@95>   \cup (IF s.phase \in {"connecting", "open"} THEN ByRuby("Closes", P!Closes(s.p)) ELSE {})
    // TLA-conn@95>   \cup ByPeer("PeerAnswers", K!PeerAnswers(s.k)) \cup ByPeer("PeerRefuses", K!PeerRefuses(s.k))
    // TLA-conn@95>   \cup ByPeer("PeerSends", K!PeerSends(s.k)) \cup ByPeer("PeerAcks", K!PeerAcks(s.k))
    // TLA-conn@95>   \cup ByPeer("PeerAcksFin", K!PeerAcksFin(s.k)) \cup ByPeer("PeerFins", K!PeerFins(s.k))
    // TLA-conn@95>   \cup ByPeer("PeerResets", K!PeerResets(s.k))
    // TLA-conn@95>   \cup {[by |-> by, to |-> [s EXCEPT !.kick = TRUE]] :
    // TLA-conn@95>         by \in {by \in Kicked : CASE by = "TimesOut" -> ENABLED TimesOut
    // TLA-conn@95>                                    [] by = "Ages" -> ENABLED Ages
    // TLA-conn@95>                                    [] by = "Late" -> ENABLED Late
    // TLA-conn@95>                                    [] by = "ListenerCloses" -> ENABLED ListenerCloses
    // TLA-conn@95>                                    [] by = "RubyAccepts" -> ENABLED RubyAccepts
    // TLA-conn@95>                                    [] by = "Orphan" -> ENABLED Orphan}}
    // TLA-conn@95> \* Polled is what poll is asked of a connection's pair, and whether poll
    // TLA-conn@95> \* watches the pair. A connection that Ruby makes is watched for Ruby
    // TLA-conn@95> \* giving it up, and one that waits for its listener has no pair.
    // TLA-conn@95> Polled(t) == IF t.phase = "open" THEN [read |-> AskIn(t), write |-> AskOut(t), watched |-> Watched(t)]
    // TLA-conn@95>              ELSE [read |-> FALSE, write |-> FALSE, watched |-> t.phase = "connecting"]
    // TLA-conn@95> Stack ==
    // TLA-conn@95>        (IF s.at = "idle" /\ ~s.closing /\ s.phase # "removed"
    // TLA-conn@95>         THEN {[act |-> "orphan", phase |-> s.phase, from |-> PairSight(s.p), to |-> PairSight(Forsaken(s))]}
    // TLA-conn@95>         ELSE {})
    // TLA-conn@95>   \cup (IF s.at = "idle" /\ s.closing /\ s.phase # "removed"
    // TLA-conn@95>         THEN {[act |-> "finish", phase |-> s.phase, from |-> SockSight(s.k), to |-> SockSight(Aborted(s))]}
    // TLA-conn@95>         ELSE {})
    // TLA-conn@95>   \cup (IF s.phase # "removed"
    // TLA-conn@95>         THEN {[act |-> "sweep", phase |-> s.phase, from |-> SockSight(s.k), swept |-> Swept(s)]}
    // TLA-conn@95>         ELSE {})
    // TLA-conn@95>   \cup (IF s.at = "idle" /\ s.phase # "removed" /\ K!Owes(s.k)
    // TLA-conn@95>         THEN {[act |-> "dispatch", phase |-> s.phase, from |-> SockSight(s.k),
    // TLA-conn@95>                to |-> SockSight(K!Sent(s.k)), swept |-> Swept([s EXCEPT !.k = K!Sent(@)])]}
    // TLA-conn@95>         ELSE {})
    // TLA-conn@95>   \cup (IF Asleep(s)
    // TLA-conn@95>         THEN {[act |-> "wake", phase |-> s.phase, asks |-> Polled(s), left |-> s.left, wait |-> s.wait,
    // TLA-conn@95>                done |-> s.p.done, by |-> e.by, removed |-> e.to.phase = "removed"] :
    // TLA-conn@95>               e \in {e \in Comes : e.to.kick \/ FdReady(e.to)}}
    // TLA-conn@95>         ELSE {})

    /// Returns the byte at a place in a stream that the test moves. The
    /// model counts bytes, and the test numbers them, so that a byte that
    /// carry loses, moves twice or puts out of its order arrives where
    /// another is due. No byte is 0, which a buffer that nothing wrote
    /// holds.
    fn byte(at: usize) -> u8 {
        (at % 251) as u8 + 1
    }

    /// Returns how many of `len` bytes from a place `at` in a stream a
    /// ring of `cap` bytes holds before it wraps, if the first byte of the
    /// stream is at `start` in its storage. smoltcp's socket keeps each
    /// way in such a ring. It gives what the ring holds, or its room for
    /// more, as far as the end of the storage, and then from its start.
    fn piece(at: usize, len: usize, cap: usize, start: usize) -> usize {
        len.min(cap - (at + start) % cap)
    }

    /// A pair that is the record of the module "pair". Each call does
    /// what the module says of it. What Ruby wrote ends at `wrote`, a
    /// place in its stream that the model does not have. A read gives the
    /// next of those bytes, and a write must give the next byte of the
    /// peer's stream, which is at `for_ruby`.
    #[derive(Debug, PartialEq)]
    struct ModelPair {
        /// say keeps here the status that Ruby is told. The module has no
        /// such field.
        said: Cell<Option<u8>>,
        wrote: usize,
        from_ruby: usize,
        for_ruby: usize,
        from_shut: bool,
        for_shut: bool,
        gone: String,
        err: bool,
        done: bool,
        deaf: bool,
        told: bool,
        cap: usize,
    }

    impl PairCalls for ModelPair {
        /// The pair takes the status where it would take a write.
        fn say(&self, status: u8) -> bool {
            let says = !self.for_shut && self.gone == "no" && self.for_ruby < self.cap;
            if says {
                self.said.set(Some(status));
            }
            says
        }

        fn read(&mut self, buf: &mut [u8]) -> Took {
            if self.from_ruby > 0 {
                let n = self.from_ruby.min(buf.len());
                let at = self.wrote - self.from_ruby;
                buf[..n].iter_mut().enumerate().for_each(|(i, b)| *b = byte(at + i));
                self.from_ruby -= n;
                Took::Bytes(n)
            } else if self.err {
                self.err = false;
                Took::Reset
            } else if self.from_shut {
                self.done = true;
                Took::End
            } else {
                Took::Nothing
            }
        }

        fn done(&self) -> bool {
            self.done
        }

        fn stop(&mut self) {
            (self.from_shut, self.done) = (true, true);
        }

        fn write(&mut self, buf: &[u8]) -> Gave {
            if self.for_shut || self.gone != "no" {
                self.deaf = true;
                Gave::Refused
            } else if self.for_ruby < self.cap {
                let n = buf.len().min(self.cap - self.for_ruby);
                let due: Vec<u8> = (self.for_ruby..self.for_ruby + n).map(byte).collect();
                assert_eq!(buf[..n], due[..], "Ruby is given bytes out of the peer's stream");
                self.for_ruby += n;
                Gave::Bytes(n)
            } else {
                Gave::Full
            }
        }

        fn deaf(&self) -> bool {
            self.deaf
        }

        fn end(&mut self) {
            (self.for_shut, self.told) = (true, true);
        }

        fn told(&self) -> bool {
            self.told
        }

        fn hangup(&self) -> Hangup {
            match (self.from_shut && self.for_shut, self.err) {
                (true, true) => Hangup::Unread,
                (true, false) => Hangup::Yes,
                (false, _) => Hangup::No,
            }
        }

        fn shut(&mut self) {
            (self.from_shut, self.for_shut) = (true, true);
        }
    }

    /// A socket that is the record of the module "sock", as far as carry
    /// can see it. Each call does what the module says of it. What the
    /// peer sent ends at `sent`, a place in its stream that the model
    /// does not have. A drain gives the oldest bytes that the socket
    /// holds, and a fill must give the next byte of Ruby's stream, which
    /// is at `tx`. Each gives no more than its ring holds before it wraps,
    /// so carry has to ask again for the rest. The first byte of Ruby's
    /// stream is at `tx_start` in the storage of its ring, and the first
    /// of the peer's stream is at `rx_start` in the storage of its own.
    #[derive(Debug, PartialEq)]
    struct ModelSock {
        sent: usize,
        tx_start: usize,
        rx_start: usize,
        up: Up,
        down: bool,
        tx: usize,
        rx: usize,
        cut: bool,
        owed: String,
        tx_cap: usize,
        rx_cap: usize,
    }

    impl SockCalls for ModelSock {
        fn up(&self) -> Up {
            self.up
        }

        fn down_open(&self) -> bool {
            self.down
        }

        fn has_room(&self) -> bool {
            self.up == Up::Open && self.tx < self.tx_cap
        }

        fn fill<R: Moved>(&mut self, read: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
            if !self.has_room() {
                return None;
            }
            let mut buf = vec![0; piece(self.tx, self.tx_cap - self.tx, self.tx_cap, self.tx_start)];
            let found = read(&mut buf);
            let due: Vec<u8> = (self.tx..self.tx + found.bytes()).map(byte).collect();
            assert_eq!(buf[..found.bytes()], due[..], "the peer is sent bytes out of Ruby's stream");
            self.tx += found.bytes();
            Some(found)
        }

        fn all_acknowledged(&self) -> bool {
            self.tx == 0
        }

        fn end(&mut self) {
            self.up = Up::Ending;
        }

        fn holds(&self) -> bool {
            self.rx > 0
        }

        fn drain<R: Moved>(&mut self, write: impl FnOnce(&[u8]) -> R) -> Option<R> {
            if !self.holds() {
                return None;
            }
            let at = self.sent - self.rx;
            let held: Vec<u8> = (at..at + piece(at, self.rx, self.rx_cap, self.rx_start)).map(byte).collect();
            let found = write(&held);
            self.rx -= found.bytes();
            Some(found)
        }
    }

    impl ModelSock {
        /// Does what the module says of Sock::abort.
        fn abort(&mut self) {
            if self.up != Up::Ended || self.down {
                self.owed = "rst".into();
            }
            (self.up, self.down, self.cut, self.tx) = (Up::Ended, false, true, 0);
        }

        /// Does what the module says of Sock::reset.
        fn reset(&mut self) {
            let resets = self.up != Up::Ended || self.down;
            self.abort();
            if resets {
                self.owed = "rsts".into();
            }
        }

        /// Does what step does to the socket of a connection that it
        /// aborts.
        fn ends(&mut self, closing: bool) {
            if closing {
                self.reset();
            } else {
                self.abort();
            }
        }
    }

    /// What Sight is of a state, with the phase and the two times as the
    /// model names them.
    type Sight = (ModelPair, ModelSock, String, String, String);

    /// Returns what the model has of a Sight, which is all of it but the
    /// places where the two streams end.
    fn counts((mut pair, mut sock, left, wait, phase): Sight) -> Sight {
        (pair.wrote, sock.sent) = (0, 0);
        (pair, sock, left, wait, phase)
    }

    /// Says whether poll returns for a pair of the model, when it is asked
    /// these events of it, as the module "pair" says that poll reports. It
    /// reports a hangup, and bytes that Ruby left unread, unasked.
    fn ready(pair: &ModelPair, asked: Option<libc::c_short>) -> bool {
        let has = |event: libc::c_short| asked.is_some_and(|events| events & event != 0);
        let readable = pair.from_ruby > 0 || pair.from_shut;
        let writable = 4 * pair.for_ruby <= pair.cap;
        let reported = has(libc::POLLIN) && readable || has(libc::POLLOUT) && writable;
        asked.is_some() && (reported || pair.from_shut && pair.for_shut || pair.err)
    }

    /// Returns the half of a line of Passes that is under `side`. Each
    /// stream begins at the first byte that the socket or the pair holds
    /// of it: Ruby's at the first that the socket holds, which the peer
    /// has yet to acknowledge, and the peer's at the first that the pair
    /// holds, which Ruby has yet to read. In the storage of the ring that
    /// sends, Ruby's stream begins at `tx_start`, and in the storage of the
    /// ring that receives, the peer's stream begins at `rx_start`.
    fn sight(f: &HashMap<String, String>, side: &str, (tx_start, rx_start): (usize, usize)) -> Sight {
        let text = |name: &str| f[&format!("{side}.{name}")].clone();
        let count = |name: &str| text(name).parse::<usize>().unwrap();
        let mut pair = pair_at(f, &format!("{side}.pair"));
        (pair.wrote, pair.cap) = (count("sock.tx") + count("pair.fromRuby"), f["caps.pair"].parse().unwrap());
        let mut sock = sock_at(f, &format!("{side}.sock"));
        (sock.sent, sock.tx_start, sock.rx_start) = (count("pair.forRuby") + count("sock.rx"), tx_start, rx_start);
        (sock.tx_cap, sock.rx_cap) = (f["caps.tx"].parse().unwrap(), f["caps.rx"].parse().unwrap());
        (pair, sock, text("left"), text("wait"), text("phase"))
    }

    /// Returns the pair of the model that is under `at` in a line of
    /// TLC's file, with 0 for the end of Ruby's stream and for the size of
    /// the pair.
    fn pair_at(f: &HashMap<String, String>, at: &str) -> ModelPair {
        let text = |name: &str| f[&format!("{at}.{name}")].clone();
        let flag = |name: &str| text(name) == "TRUE";
        let count = |name: &str| text(name).parse::<usize>().unwrap();
        ModelPair {
            said: Cell::new(None),
            wrote: 0,
            from_ruby: count("fromRuby"),
            for_ruby: count("forRuby"),
            from_shut: flag("fromShut"),
            for_shut: flag("forShut"),
            gone: text("gone"),
            err: flag("err"),
            done: flag("done"),
            deaf: flag("deaf"),
            told: flag("told"),
            cap: 0,
        }
    }

    /// Returns the socket of the model that is under `at` in a line of
    /// TLC's file, with 0 for the end of the peer's stream, for the places
    /// where the rings begin and for their sizes.
    fn sock_at(f: &HashMap<String, String>, at: &str) -> ModelSock {
        let text = |name: &str| f[&format!("{at}.{name}")].clone();
        let count = |name: &str| text(name).parse::<usize>().unwrap();
        let up = match text("up").as_str() {
            "open" => Up::Open,
            "ending" => Up::Ending,
            _ => Up::Ended,
        };
        ModelSock {
            sent: 0,
            tx_start: 0,
            rx_start: 0,
            up,
            down: text("down") == "TRUE",
            tx: count("tx"),
            rx: count("rx"),
            cut: text("cut") == "TRUE",
            owed: text("owed"),
            tx_cap: 0,
            rx_cap: 0,
        }
    }

    /// The moment of each pass that the test makes.
    const NOW: Duration = Duration::from_secs(1_000_000);

    /// Returns one of the two times of an open connection as the model
    /// names it. The time is late when it began `limit` ago.
    fn named(since: Option<Duration>, limit: Duration) -> &'static str {
        match since {
            None => "no",
            Some(since) if NOW - since >= limit => "late",
            Some(_) => "yes",
        }
    }

    /// Returns a time that the model names so.
    fn since(name: &str, limit: Duration) -> Option<Duration> {
        match name {
            "no" => None,
            "late" => Some(NOW - limit),
            _ => Some(NOW - Duration::from_secs(1)),
        }
    }

    #[test]
    fn a_connection_does_what_the_model_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote. Without the file
        // there is nothing to hold carry to, as a Ruby test has nothing
        // to run against without its fixture.
        let Some(path) = std::env::var_os("SALLYPORT_PASSES") else { return };
        let passes = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        assert!(passes.lines().count() > 1000, "TLC reaches more states than {path:?} has");
        let flag = |b: bool| b.to_string().to_uppercase();
        for line in passes.lines() {
            let f = fields(line);
            if f["at"] == "shake" {
                let (pair, mut sock, left, wait, phase) = sight(&f, "from", (0, 0));
                let gone = if phase == "connecting" { pair.hangup() != Hangup::No } else { f["listens"] == "FALSE" };
                let opening = match f["opening"].as_str() {
                    "pending" => Opening::Pending,
                    "done" => Opening::Done,
                    _ => Opening::Failed,
                };
                let old = f["old"] == "TRUE";
                // Phase::watch must not ask of the socket of a connection
                // whose handshake is not over. The phase began as long ago
                // as the record says.
                let began = NOW - if old { SYN_WAIT } else { Duration::from_secs(1) };
                let (ours, _ruby) = sys::socketpair(libc::SOCK_STREAM).unwrap();
                let early = if phase == "connecting" {
                    Phase::Connecting { pair: Pair::new(ours), since: began }
                } else {
                    Phase::Listening { listener: 0, since: began }
                };
                let asked = early
                    .watch(|_| panic!("Phase::watch asks of the socket of a connection whose handshake is not over"))
                    .map(|watched| watched.events);
                assert_eq!(flag(ready(&pair, asked)), f["ready"], "poll returns otherwise in {line}");
                let said = format!("{:?}", shake(gone, opening, old)).to_lowercase();
                assert_eq!(said, f["shake"], "shake says otherwise in {line}");
                // step goes on as Begin says. The listener's pair takes the
                // connection if it has room, and the model then has Ruby
                // told "ok".
                let begun = if phase == "connecting" {
                    greet(&pair, opening, old)
                } else {
                    let room = f["room"] == "TRUE";
                    admit(shake(gone, opening, old), || {
                        pair.said.set(room.then_some(status::OK));
                        if room {
                            Sent::Ok
                        } else {
                            Sent::Full
                        }
                    })
                };
                // step resets the socket of a connection that it aborts.
                let phase = match begun {
                    Begun::Waits => phase,
                    Begun::Opens => "open".into(),
                    Begun::Ends(fate) => {
                        if let Fate::Abort = fate {
                            sock.ends(f["from.closing"] == "TRUE");
                        }
                        "dead".into()
                    }
                };
                let told = match pair.said.take() {
                    None => "none",
                    Some(status::OK) => "ok",
                    Some(status::REFUSED) => "refused",
                    Some(status::TIMED_OUT) => "timedout",
                    Some(other) => panic!("the model has no status {other}"),
                };
                let after = counts((pair, sock, left, wait, phase));
                let want = (counts(sight(&f, "to", (0, 0))), f["said"].as_str());
                assert_eq!((after, told), want, "step begins otherwise from {line}");
                continue;
            }
            // Each ring of the socket may begin at any place in its
            // storage, wherever the other begins. Each pair of places gives
            // carry the bytes in other pieces, and the outcome must be the
            // same.
            let cap = |name: &str| f[&format!("caps.{name}")].parse::<usize>().unwrap();
            for at in (0..cap("tx")).flat_map(|tx| (0..cap("rx")).map(move |rx| (tx, rx))) {
                let (mut pair, mut sock, left, wait, _) = sight(&f, "from", at);
                let asked = asks(&pair, sock.has_room(), sock.holds(), left != "no");
                let ask = |name: &str, event| if f[&format!("asks.{name}")] == "TRUE" { event } else { 0 };
                let watched =
                    (f["asks.watched"] == "TRUE").then_some(ask("read", libc::POLLIN) | ask("write", libc::POLLOUT));
                assert_eq!(asked, watched, "poll is asked otherwise in {line}");
                assert_eq!(flag(ready(&pair, asked)), f["ready"], "poll returns otherwise in {line}");

                let (mut left, mut wait) = (since(&left, TCP_TIMEOUT), since(&wait, FIN_WAIT));
                let closing = f["from.closing"] == "TRUE";
                let fate = match f["at"].as_str() {
                    "idle" => carry(&mut pair, &mut sock, &mut left, &mut wait, NOW, closing),
                    "take" => take(&mut pair, &mut sock).unwrap_or(Fate::Rest),
                    "give" => {
                        give(&mut pair, &mut sock);
                        Fate::Rest
                    }
                    "end" => {
                        end(&mut pair, &sock);
                        Fate::Rest
                    }
                    "judge" => judge(&pair, &sock, &mut left, &mut wait, NOW, closing),
                    at => panic!("the model has no step {at}"),
                };
                // step resets the socket of a connection that carry aborts.
                let phase = match fate {
                    Fate::Rest => "open",
                    Fate::Close => "dead",
                    Fate::Abort => {
                        sock.ends(closing);
                        "dead"
                    }
                };
                let after = (pair, sock, named(left, TCP_TIMEOUT).into(), named(wait, FIN_WAIT).into(), phase.into());
                let want = counts(sight(&f, "to", at));
                assert_eq!(counts(after), want, "the code goes otherwise from {line}, with rings from {at:?}");
            }
        }
        // `rake conform` stops unless a test prints that it held the code
        // to the file.
        println!("{} lines, held to {}", passes.lines().count(), std::path::Path::new(&path).display());
    }

    /// Returns a connection in a phase that the model names, with a pair
    /// for the phases that have one.
    fn planted<P>(name: &str, pair: P) -> Phase<P> {
        match name {
            "connecting" => Phase::Connecting { pair, since: Duration::ZERO },
            "listening" => Phase::Listening { listener: 0, since: Duration::ZERO },
            "open" => Phase::open(pair),
            "dead" => Phase::Dead,
            other => panic!("the model has no phase {other}"),
        }
    }

    // The loop does three things to a connection outside a pass, and each
    // is a function here: forsake when the tunnel closes, finish when the
    // linger is over, and swept at the end of each turn. TLC writes the
    // elements of Stack, and the test gives each function a pair and a
    // socket of the model in each of those states.
    #[test]
    fn the_loop_does_what_the_model_says_to_a_connection_outside_a_pass() {
        let Some(path) = std::env::var_os("SALLYPORT_STACK") else { return };
        let lines = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        assert!(lines.lines().count() > 100, "TLC reaches more states than {path:?} has");
        let mut held = 0;
        for line in lines.lines() {
            let f = fields(line);
            held += 1;
            match f["act"].as_str() {
                // A test in tcp.rs holds the stack to these.
                "dispatch" | "wake" => held -= 1,
                "orphan" => {
                    // A phase that has no pair leaves the pair of the
                    // model as it was.
                    let mut phase = planted(&f["phase"], pair_at(&f, "from"));
                    forsake(&mut phase);
                    let pair = match phase {
                        Phase::Connecting { pair, .. } | Phase::Open(Open { pair, .. }) => pair,
                        _ => pair_at(&f, "from"),
                    };
                    assert_eq!(pair, pair_at(&f, "to"), "orphan leaves the pair otherwise from {line}");
                }
                "finish" => {
                    let mut sock = sock_at(&f, "from");
                    let mut phase = planted(&f["phase"], ());
                    finish(&mut phase, || sock.reset());
                    assert_eq!(sock, sock_at(&f, "to"), "abort leaves the socket otherwise from {line}");
                    assert!(matches!(phase, Phase::Dead), "abort leaves the connection open from {line}");
                }
                "sweep" => {
                    let asked = Cell::new(false);
                    let owes = || {
                        asked.set(true);
                        f["from.owed"] != "none"
                    };
                    let gone = swept(&planted(&f["phase"], ()), owes);
                    assert_eq!(gone.to_string().to_uppercase(), f["swept"], "sweep goes otherwise from {line}");
                    assert!(
                        !asked.get() || f["phase"] == "dead",
                        "sweep asks the socket of a live connection in {line}"
                    );
                }
                act => panic!("the model has no act {act}"),
            }
        }
        println!("{held} lines of orphan, finish and sweep, held to {}", std::path::Path::new(&path).display());
    }

    #[test]
    fn the_kernel_is_held_in_each_state_of_the_pair_that_the_model_reaches() {
        // A test in pair.rs makes each step of the module "pair" on a pair
        // of the kernel, in each state that the model "pairs" reaches, but
        // those inside a close. Each state of the pair in Passes must be
        // one of them, unless it is inside a close. `rake conform` names
        // both files.
        let names = ("SALLYPORT_PASSES", "SALLYPORT_PAIR_STEPS");
        let (Some(passes), Some(steps)) = (std::env::var_os(names.0), std::env::var_os(names.1)) else { return };
        let read =
            |path: &std::ffi::OsString| std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let fields_of_pair = ["fromRuby", "forRuby", "fromShut", "forShut", "gone", "err", "done", "deaf", "told"];
        let state = |f: &HashMap<String, String>, cap: &str, side: &str| {
            let mut state = vec![f[cap].clone()];
            state.extend(fields_of_pair.iter().map(|name| f[&format!("{side}{name}")].clone()));
            state.join(" ")
        };
        let held: HashSet<String> = read(&steps).lines().map(|line| state(&fields(line), "cap", "from.")).collect();
        let mut reached = HashSet::new();
        for line in read(&passes).lines() {
            let f = fields(line);
            for side in ["from.pair.", "to.pair."] {
                if f[&format!("{side}gone")] != "going" {
                    reached.insert(state(&f, "caps.pair", side));
                }
            }
        }
        for state in &reached {
            assert!(held.contains(state), "the kernel is held in no state {state} of the pair");
        }
        println!("{} states of the pair, held to {}", reached.len(), std::path::Path::new(&steps).display());
    }
}
