//! This file says what the stack may ask of a TCP socket, and what it
//! may take for granted.
//!
//! smoltcp's socket has eleven states, and carry needs to know two things
//! of each direction. Each method here says what the stack relies on.
//! Where smoltcp does not give that by itself, the method says what makes
//! it so, and which test holds smoltcp to it. Nothing else in the library
//! makes a socket, or names a state of one.

use crate::isn;
use smoltcp::iface::Context;
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SDuration, Instant as SInstant};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// A Socket is smoltcp's socket for one TCP connection.
pub type Socket = tcp::Socket<'static>;

/// A socket holds this many bytes that Ruby wrote, until the peer has
/// acknowledged them.
pub const SEND_BUF: usize = 256 * 1024;
/// A socket holds this many bytes that the peer sent, until the pair has
/// room for them. The peer sends this much at the most in one round
/// trip. It is more than a TCP header can say, so smoltcp scales the
/// window, and the number in a header counts 8 bytes.
pub const RECV_BUF: usize = 256 * 1024;
/// A connection is dead when its peer has sent nothing for this long.
/// smoltcp counts the silence whether or not anything waits to be
/// acknowledged, so a connection has to ask a quiet peer to answer.
pub const TCP_TIMEOUT: Duration = Duration::from_secs(300);
/// A connection asks its peer for an ACK when the peer has been quiet for
/// this long.
const KEEP_ALIVE: Duration = Duration::from_secs(75);
/// The retransmission timer waits this long at the least for a segment
/// to be acknowledged. smoltcp's waits a second by default, as RFC 6298
/// advises, and that of Linux waits 200 ms. A peer may delay an ACK for
/// nearly as long, so a shorter wait would send again what was not lost.
const MIN_RTO: Duration = Duration::from_millis(200);
/// A reset at the close of the tunnel goes this many times, and this long
/// after the one before it. The peer is not answered once the tunnel has
/// stopped, so it is sent again for a loss, and the wait keeps a loss that
/// takes datagrams in a burst from taking every copy. The copy's model
/// test has the same two numbers.
pub const RESET_COPIES: u8 = 2;
pub const RESET_GAP: Duration = Duration::from_millis(10);
/// The connections that a close resets begin to send their resets at one
/// of this many times, RESET_GAP / RESET_SLOTS apart, in turn. A close of
/// many connections then sends a tenth of their resets in each
/// millisecond, and not all of them in one burst, which a UDP buffer on
/// the way may have no room for. Each connection sends its resets in the
/// same slot of the gaps that follow its first, so all have left within
/// four gaps, sooner than the shortest hold. A pace with a bound on the
/// resets in a millisecond would keep a close of many connections for as
/// long as it took to send them all.
pub const RESET_SLOTS: u32 = 10;
/// After the resets of a close, the tunnel serves on for twice the
/// largest smoothed round-trip time of the connections that it reset, and
/// for this long at the least and at the most. A peer such as Linux
/// answers a reset that it does not take with a challenge ACK, and the
/// stack answers that with a reset at the number in its ACK, which the
/// peer takes. So the hold is to last for the round trip of the first
/// reset, with room for one that took longer. The least is for a clock
/// that wakes late, and the most bounds a close.
pub const HOLD_LEAST: Duration = Duration::from_millis(50);
pub const HOLD_MOST: Duration = Duration::from_millis(500);

// The module "sock" is this contract as the model "conn" has it. The
// lines of the module are here and beside the calls below.
//
// TLA-sock> \* This is one connection's socket as sock.rs lets the stack see it, with
// TLA-sock> \* what the peer and time may do to it. A state of the socket is a record
// TLA-sock> \* with these fields.
// TLA-sock> \*   pending  the handshake is not over
// TLA-sock> \*   up       the stream to the peer is "open", "ending" (our FIN is
// TLA-sock> \*            queued) or "ended"
// TLA-sock> \*   down     the peer may still send
// TLA-sock> \*   tx       the bytes that the socket holds and the peer has not
// TLA-sock> \*            acknowledged
// TLA-sock> \*   rx       the bytes that the socket holds for Ruby
// TLA-sock> \*   owed     what the socket has yet to send that is no data, which is
// TLA-sock> \*            "none", "ack", "rst" or "rsts" (more than one reset)
// TLA-sock> \*   cut      the connection is reset or timed out, by either side, or
// TLA-sock> \*            aborted once both streams had ended, which sends nothing
// TLA-sock> \*   fin      the peer's FIN has arrived
// TLA-sock> \*   gone     the peer reset the connection, or it is silent for good
// TLA-sock> \*   quota    the bytes that the peer may still send
// TLA-sock> EXTENDS Naturals
// TLA-sock> CONSTANTS TxCap, RxCap, Budget, Fault
// TLA-sock> When(cond, x) == IF cond THEN {x} ELSE {}
// TLA-sock> New == [pending |-> TRUE, up |-> "open", down |-> TRUE, tx |-> 0, rx |-> 0, owed |-> "none",
// TLA-sock>         cut |-> FALSE, fin |-> FALSE, gone |-> FALSE, quota |-> Budget]
// TLA-sock> \* A connection that is cut has no stream left, and what the socket held
// TLA-sock> \* for the peer is gone.
// TLA-sock> Cut(k) == [k EXCEPT !.pending = FALSE, !.up = "ended", !.down = FALSE, !.cut = TRUE, !.tx = 0]
// TLA-sock> \* The peer may finish the handshake or refuse it. Then it may send,
// TLA-sock> \* acknowledge, end its stream and reset the connection, in any order.
// TLA-sock> \* Each of these is the set of the states that a packet of the peer leads
// TLA-sock> \* to, and it is empty when the peer cannot send that packet.
// TLA-sock> PeerAnswers(k) == When(k.pending /\ ~k.gone, [k EXCEPT !.pending = FALSE])
// TLA-sock> PeerRefuses(k) == When(k.pending /\ ~k.gone, [Cut(k) EXCEPT !.gone = TRUE])
// TLA-sock> PeerSends(k) == When(~k.pending /\ ~k.gone /\ k.down /\ k.rx < RxCap /\ k.quota > 0,
// TLA-sock>                      [k EXCEPT !.rx = @ + 1, !.quota = @ - 1])
// TLA-sock> PeerAcks(k) == When(~k.gone /\ k.tx > 0, [k EXCEPT !.tx = @ - 1])
// TLA-sock> \* Our FIN follows our data, so it is acknowledged after the data.
// TLA-sock> PeerAcksFin(k) == When(~k.gone /\ k.tx = 0 /\ k.up = "ending", [k EXCEPT !.up = "ended"])
// TLA-sock> \* The socket takes the peer's FIN only when it has taken all that the
// TLA-sock> \* peer sent before it. smoltcp as its project has it does not see to
// TLA-sock> \* that: it takes the FIN of a segment that it cut at the end of the
// TLA-sock> \* window. The copy passes over such a FIN, which is part of its
// TLA-sock> \* deviation "receive-window".
// TLA-sock> PeerFins(k) == When(~k.pending /\ ~k.gone /\ k.down,
// TLA-sock>                     [k EXCEPT !.down = FALSE, !.fin = TRUE, !.owed = "ack"])
// TLA-sock> \* A reset leaves what was received for Ruby to read, and leaves nothing
// TLA-sock> \* to send.
// TLA-sock> PeerResets(k) == When(~k.pending /\ ~k.gone /\ ~k.cut,
// TLA-sock>                       [Cut(k) EXCEPT !.gone = TRUE, !.owed = "none"])
// TLA-sock> Packet(k) == PeerAnswers(k) \cup PeerRefuses(k) \cup PeerSends(k) \cup PeerAcks(k)
// TLA-sock>              \cup PeerAcksFin(k) \cup PeerFins(k) \cup PeerResets(k)
// TLA-sock> \* The peer may also go silent for good, at any time.
// TLA-sock> Silence(k) == When(~k.gone, [k EXCEPT !.gone = TRUE])
// TLA-sock> \* smoltcp cuts a connection that has taken nothing from its peer for
// TLA-sock> \* TCP_TIMEOUT, and resets the peer. It counts the silence whether or not
// TLA-sock> \* anything waits for an answer. So the socket asks a quiet peer to
// TLA-sock> \* answer, with set_keep_alive, and it hears a peer that is there. The
// TLA-sock> \* stack's clock does not count the time that the thread stood still, so
// TLA-sock> \* the socket has asked by then. And the copy takes what a peer sent as
// TLA-sock> \* far as any end of the window that it gave, which is the rest of
// TLA-sock> \* "receive-window". So a peer that filled a window which has shut is
// TLA-sock> \* heard when it answers.
// TLA-sock> TimesOut(k) == When(~(k.up = "ended" /\ ~k.down) /\ (k.gone \/ Fault = "no keep-alive"),
// TLA-sock>                     [Cut(k) EXCEPT !.owed = "rst"])
// TLA-sock> \* Stack::poll has smoltcp send what a socket owes. That is one packet,
// TLA-sock> \* and the first round of a poll sends it, whatever the other sockets
// TLA-sock> \* have to send. The socket delays none of it: Sock::make has it
// TLA-sock> \* acknowledge at once. A socket that owes more than one reset sends
// TLA-sock> \* them RESET_GAP apart, and this step is the polls until one is left.
// TLA-sock> Sent(k) == [k EXCEPT !.owed = IF @ = "rsts" THEN "rst" ELSE "none"]

// The module "sock" takes for granted that a peer which is there
// acknowledges what it is sent, its FIN too. The model "ack" shows that
// of a peer which is a socket of the same kind. It is of two sockets that
// Sock::make made, at the two ends of one connection, and of the path
// between them. What a socket does is in the copy of smoltcp, beside the
// functions that the lines describe, in vendor/smoltcp/src/socket/tcp.rs.
// The rest of the model is here. A test beside that file,
// tcp/test/model.rs, holds the sockets of the copy to the model, and
// "rake conform" runs it.
//
// TLA-ack@0> \* Each end has octets for the other, and has them from the start. The
// TLA-ack@0> \* model says which segments a socket sends and which it takes, how it
// TLA-ack@0> \* numbers a segment that has no data, and what its timers do. It begins
// TLA-ack@0> \* when the handshake is over: end "a" made the connection, and end "b"
// TLA-ack@0> \* took it. The program of an end can close its stream, and its socket
// TLA-ack@0> \* then sends a FIN. The connection of a socket ends when the remote
// TLA-ack@0> \* acknowledges its FIN in LAST-ACK, when TIME-WAIT is over, when it takes
// TLA-ack@0> \* a reset, or when it sends one. The interface answers a segment for a
// TLA-ack@0> \* socket whose connection has ended with a reset. A socket can send
// TLA-ack@0> \* keep-alives. The program of an end can abort its connection, and a
// TLA-ack@0> \* socket can have a timeout. The path can lose a segment, and it can carry
// TLA-ack@0> \* a segment past an older one. The data of a later segment then comes out
// TLA-ack@0> \* of order. A socket holds such data, and takes it when it has the octets
// TLA-ack@0> \* before it. An end can also be any TCP in place of a socket. Such an end
// TLA-ack@0> \* sends any segment at any time. It stands for a remote that breaks the
// TLA-ack@0> \* rules of TCP, and for a path that delays, repeats or reorders segments
// TLA-ack@0> \* without limit.
// TLA-ack@0> EXTENDS Integers, Sequences, FiniteSets
// TLA-ack@0> CONSTANTS Data,     \* the octets that each end has to send
// TLA-ack@0>           Room,     \* the octets that the receive buffer of each end holds, as RECV_BUF says
// TLA-ack@0>           Unit,     \* the octets in a unit of the window that each end tells of, which the window scale makes 8
// TLA-ack@0>           Mss,      \* the octets that a segment holds at the most
// TLA-ack@0>           Haste,    \* a timer expires only while fewer segments than this are on their way
// TLA-ack@0>           Losses,   \* the segments that the path may lose
// TLA-ack@0>           Swaps,    \* the segments that the path may carry past an older one
// TLA-ack@0>           Reads,    \* the ends whose program reads what its socket has taken
// TLA-ack@0>           Sockets,  \* the ends that have a socket of the code, and any other end is any TCP
// TLA-ack@0>           Closes,   \* the ends whose program closes its stream
// TLA-ack@0>           Early,    \* the ends of Closes whose program may close before all its octets are acknowledged
// TLA-ack@0>           Keeps,    \* the ends whose socket sends a keep-alive when it has been quiet a while
// TLA-ack@0>           Aborts,   \* the ends whose program may abort its connection
// TLA-ack@0>           Timeouts, \* the ends whose socket has a timeout
// TLA-ack@0>           Fault     \* the fault that a variant puts in, or "none"
// TLA-ack@0> VARIABLE s
// TLA-ack@0> Ends == {"a", "b"}
// TLA-ack@0> Other(e) == IF e = "a" THEN "b" ELSE "a"
// TLA-ack@0> Min(x, y) == IF x < y THEN x ELSE y
// TLA-ack@0> Max(x, y) == IF x > y THEN x ELSE y
// TLA-ack@0> Less(x, y) == IF x > y THEN x - y ELSE 0
// TLA-ack@0> \* Data, Room and Unit each have a value for each end. The ends of a
// TLA-ack@0> \* configuration may differ in each.
// TLA-ack@0> ASSUME \A size \in {Data, Room, Unit} : DOMAIN size = Ends
// TLA-ack@0> \* RECV_BUF is a whole number of units, and so is Room. The window scale
// TLA-ack@0> \* is a count of bits, 14 at the most, so a unit is a power of two.
// TLA-ack@0> ASSUME \A e \in Ends : Room[e] % Unit[e] = 0 /\ \E n \in 0..14 : Unit[e] = 2^n
// TLA-ack@0> \* The window field of a segment has 16 bits, and a socket of the code
// TLA-ack@0> \* tells of 65535 units at the most. The model has no such limit, so a
// TLA-ack@0> \* buffer holds no more units than that.
// TLA-ack@0> ASSUME \A e \in Ends : Room[e] \div Unit[e] <= 65535
// TLA-ack@0> \* The assembler of the code holds four ranges of octets at the most. If a
// TLA-ack@0> \* segment makes a fifth range, the code drops its data and sends no
// TLA-ack@0> \* answer, as a test of two stacks in tcp.rs shows. The octets that a
// TLA-ack@0> \* socket holds are beyond rcv, and before the end of its buffer and the
// TLA-ack@0> \* end of the stream. A range of them has an octet before it that the
// TLA-ack@0> \* socket does not hold. So no segment of the model makes a fifth range.
// TLA-ack@0> ASSUME \A e \in Ends : Min(Room[e], Data[Other(e)]) \div 2 <= 4
// TLA-ack@0> \* One end has a socket at the least. The path loses no segment, and keeps
// TLA-ack@0> \* the order of those that it carries, where an end is any TCP, since that
// TLA-ack@0> \* end stands for such a path.
// TLA-ack@0> ASSUME Sockets \subseteq Ends /\ Sockets # {} /\ (Sockets # Ends => Losses = 0 /\ Swaps = 0)
// TLA-ack@0> ASSUME Closes \subseteq Ends /\ Early \subseteq Closes /\ Keeps \subseteq Ends
// TLA-ack@0> ASSUME Aborts \subseteq Sockets /\ Timeouts \subseteq Sockets
// TLA-ack@0> \* A socket is a record with these fields. A sequence number counts the
// TLA-ack@0> \* octets of a stream from 0, and then the FIN of the stream, if its
// TLA-ack@0> \* program closes it. A name in brackets is that of the copy. The octet of
// TLA-ack@0> \* a probe counts as sent only when the remote has acknowledged it.
// TLA-ack@0> \*   una    the socket has processed an ACK of every octet before this
// TLA-ack@0> \*          one, and of no other (local_seq_no)
// TLA-ack@0> \*   nxt    the socket sends this octet next (remote_last_seq)
// TLA-ack@0> \*   max    the socket has sent each octet before this one, and no other
// TLA-ack@0> \*          (remote_max_seq)
// TLA-ack@0> \*   win    the remote told of this window in the last segment that the
// TLA-ack@0> \*          socket processed (remote_win_len)
// TLA-ack@0> \*   widest the remote has told of no window that is wider than this one,
// TLA-ack@0> \*          in a segment that the socket processed (remote_win_max)
// TLA-ack@0> \*   timer  this is "idle", "rto" (the retransmission timer runs), "fast"
// TLA-ack@0> \*          (a fast retransmission is due), "probe" (the timer of the
// TLA-ack@0> \*          window probe runs), "close" (the timer of TIME-WAIT runs) or
// TLA-ack@0> \*          "gap" (the socket waits to send its next reset, reset_at)
// TLA-ack@0> \*   dup    a duplicate ACK has brought a fast retransmission, and the
// TLA-ack@0> \*          socket has processed nothing but duplicate ACKs since
// TLA-ack@0> \*   rcv    the socket expects this octet next, and has taken each octet
// TLA-ack@0> \*          before it
// TLA-ack@0> \*   held   the socket holds these octets, which came out of order. Each
// TLA-ack@0> \*          is beyond rcv (assembler)
// TLA-ack@0> \*   read   the program has read this many octets
// TLA-ack@0> \*   owes   the socket has taken octets since its last segment that was
// TLA-ack@0> \*          neither a probe nor a keep-alive
// TLA-ack@0> \*   told   it told of this right edge of the window in its last segment
// TLA-ack@0> \*          that was neither a probe nor a keep-alive (remote_last_ack and
// TLA-ack@0> \*          remote_last_win)
// TLA-ack@0> \*   far    it has told of this right edge, and of none further
// TLA-ack@0> \*          (remote_adv_edge)
// TLA-ack@0> \*   hush   it sent a challenge ACK less than a second ago
// TLA-ack@0> \*          (challenge_ack_timer)
// TLA-ack@0> \*   state  the socket is in this state of RFC 9293: "established",
// TLA-ack@0> \*          "close-wait", "fin-wait-1", "fin-wait-2", "closing", "last-ack",
// TLA-ack@0> \*          "time-wait", or "closed" once its program has aborted the
// TLA-ack@0> \*          connection
// TLA-ack@0> \*   rsts   the numbers of the resets that the socket has yet to send, in
// TLA-ack@0> \*          order, where abort_with_resets aborted the connection
// TLA-ack@0> \*          (reset_seqs and resets_left)
// TLA-ack@0> \* A socket whose connection has ended is Gone, which has no remote
// TLA-ack@0> \* (tuple) and no other field.
// TLA-ack@0> \* Syn is the window that the SYN-ACK of "b" tells of. A SYN has no scale,
// TLA-ack@0> \* so its window is 65535 octets at the most, and the code tells of all
// TLA-ack@0> \* the buffer as far as that goes. Syn is the widest window that is also
// TLA-ack@0> \* no further than any edge that "b" tells of later. A socket of the code
// TLA-ack@0> \* has the least unit that lets its window tell of all its buffer. Syn is
// TLA-ack@0> \* then the window of the code. A small configuration has a unit that no
// TLA-ack@0> \* socket has with its buffer.
// TLA-ack@0> Syn == Min(Room["b"] - Unit["b"] + 1, 65535)
// TLA-ack@0> \* New is a socket when the handshake is over. End "a" knows of the
// TLA-ack@0> \* window of the SYN-ACK, and its ACK of that segment told of all its
// TLA-ack@0> \* buffer. End "b" knows of all the buffer of "a". Neither knows of a
// TLA-ack@0> \* wider window than the one it knows of now. The last segment of
// TLA-ack@0> \* "b" is its SYN-ACK. The code scales the window of that segment as it
// TLA-ack@0> \* does every other, so told of "b" is no less than the end of its
// TLA-ack@0> \* buffer. The code remembers no edge for "b" until "b" sends a segment,
// TLA-ack@0> \* where the model has Syn in far. The window of "b" is the same either
// TLA-ack@0> \* way: it ends where the buffer does.
// TLA-ack@0> New(e) ==
// TLA-ack@0>   LET made == e = "a"
// TLA-ack@0>       win == IF made THEN Syn ELSE Room["a"]
// TLA-ack@0>   IN [una |-> 0, nxt |-> 0, max |-> 0, win |-> win, widest |-> win, timer |-> "idle",
// TLA-ack@0>       dup |-> FALSE, rcv |-> 0, held |-> {}, read |-> 0, owes |-> FALSE, hush |-> FALSE,
// TLA-ack@0>       told |-> IF made THEN Room["a"] ELSE Syn * Unit["b"], far |-> IF made THEN Room["a"] ELSE Syn,
// TLA-ack@0>       state |-> "established", rsts |-> <<>>]
// TLA-ack@0> Gone == [state |-> "gone"]
// TLA-ack@0> \* The state is the two sockets, the segments that are on their way from
// TLA-ack@0> \* each end, how many the path has lost, and how many it has carried
// TLA-ack@0> \* past an older one.
// TLA-ack@0> Init == s = [sock |-> [e \in Sockets |-> New(e)], way |-> [e \in Ends |-> <<>>], lost |-> 0,
// TLA-ack@0>              swapped |-> 0]
// TLA-ack@0> \* Whatever a socket does, the outcome is the socket afterwards and the
// TLA-ack@0> \* segment that it sent, if it sent one. A segment is a record of its
// TLA-ack@0> \* sequence number, the length of its data, whether it has a FIN, its ACK
// TLA-ack@0> \* number, its window and whether it is a reset. A reset of the interface
// TLA-ack@0> \* has no ACK (rst_reply), and the model gives it the number -1. Only the
// TLA-ack@0> \* sequence number of a reset counts.
// TLA-ack@0> Reset(seq) == [seq |-> seq, len |-> 0, fin |-> FALSE, ack |-> -1, win |-> 0, rst |-> TRUE]
// TLA-ack@0> Quiet(k) == [k |-> k, out |-> <<>>]
// TLA-ack@0> Says(k, g) == [k |-> k, out |-> <<g>>]
// TLA-ack@0> \* The FIN of an end has the number Data[e]. Stream is the numbers that a
// TLA-ack@0> \* socket sends: its octets, and then its FIN once its program has closed
// TLA-ack@0> \* the stream. A socket has a FIN to send, or one that the remote has not
// TLA-ack@0> \* acknowledged, in the states of Fin (want_fin). Got is the octets of the
// TLA-ack@0> \* remote that a socket has taken, and rcv is one more once it has taken
// TLA-ack@0> \* the FIN.
// TLA-ack@0> Open(k) == k.state \in {"established", "close-wait"}
// TLA-ack@0> Stream(e, k) == IF Open(k) THEN Data[e] ELSE Data[e] + 1
// TLA-ack@0> Fin(k) == k.state \in {"fin-wait-1", "closing", "last-ack"}
// TLA-ack@0> Got(e, k) == Min(k.rcv, Data[Other(e)])
//
// TLA-ack@90> \* The path carries a segment to the other end, or loses it while it may
// TLA-ack@90> \* lose more. An end that is any TCP takes the segment at once, and what
// TLA-ack@90> \* it sends does not rest on it.
// TLA-ack@90> CanLose(t) == t.lost < Losses
// TLA-ack@90> Put(t, e, o) ==
// TLA-ack@90>   LET u == [t EXCEPT !.sock[e] = o.k]
// TLA-ack@90>   IN IF o.out = <<>> \/ Other(e) \notin Sockets THEN {u}
// TLA-ack@90>      ELSE {[u EXCEPT !.way[e] = @ \o o.out]}
// TLA-ack@90>           \cup (IF CanLose(t) THEN {[u EXCEPT !.lost = @ + 1]} ELSE {})
// TLA-ack@90> Does(t, e, outcomes) == UNION {Put(t, e, o) : o \in outcomes}
// TLA-ack@90> \* Stack::poll has smoltcp dispatch the sockets. A socket that is
// TLA-ack@90> \* dispatched sends one segment, if it has one to send.
// TLA-ack@90> Dispatch(e) == s' \in Does(s, e, Dispatches(e, s.sock[e]))
// TLA-ack@90> \* A timer expires only while fewer segments than Haste are on their way.
// TLA-ack@90> \* With a Haste of 1 it waits until the path is empty, so it never
// TLA-ack@90> \* expires before an answer could come.
// TLA-ack@90> Underway(t) == Len(t.way["a"]) + Len(t.way["b"])
// TLA-ack@90> CanExpire(t) == Underway(t) < Haste
// TLA-ack@90> \* The timer of a socket expires: that of retransmission, of a probe, of
// TLA-ack@90> \* TIME-WAIT or of the gap between two resets, whichever runs.
// TLA-ack@90> Fires(e, k) == IF k = Gone THEN {} ELSE Expires(e, k) \cup Probes(e, k) \cup Lapses(e, k) \cup Gaps(e, k)
// TLA-ack@90> Timer(e) == CanExpire(s) /\ s' \in Does(s, e, Fires(e, s.sock[e]))
// TLA-ack@90> \* The timer of a keep-alive expires. It takes a long time, so it expires
// TLA-ack@90> \* only where another timer could. No fairness asks it to expire: a
// TLA-ack@90> \* keep-alive must mend no stall.
// TLA-ack@90> Keep(e) == CanExpire(s) /\ s' \in Does(s, e, KeepsAlive(e, s.sock[e]))
// TLA-ack@90> \* The timeout of a socket expires when the socket has heard nothing from
// TLA-ack@90> \* the remote for a long time. The model takes that time to be longer than
// TLA-ack@90> \* a remote that is a socket is ever quiet while its connection lasts. So a
// TLA-ack@90> \* timeout expires only where the remote is gone and nothing is on its way
// TLA-ack@90> \* from there (Silent), and a timeout hides no stall. It expires as a timer
// TLA-ack@90> \* does, only while fewer segments than Haste are on their way.
// TLA-ack@90> Silent(t, e) == Other(e) \in Sockets /\ t.sock[Other(e)] = Gone /\ t.way[Other(e)] = <<>>
// TLA-ack@90> TimeOut(e) == CanExpire(s) /\ Silent(s, e) /\ s' \in Does(s, e, TimesOut(e, s.sock[e]))
// TLA-ack@90> \* The second in which a socket sends no other challenge ACK is over. The
// TLA-ack@90> \* model has no clock, and that second ends as a timer expires: only while
// TLA-ack@90> \* fewer segments than Haste are on their way.
// TLA-ack@90> Hushed(k) == k # Gone /\ k.hush
// TLA-ack@90> Ticks(k) == IF Hushed(k) THEN {Quiet([k EXCEPT !.hush = FALSE])} ELSE {}
// TLA-ack@90> Tick(e) == CanExpire(s) /\ s' \in Does(s, e, Ticks(s.sock[e]))
// TLA-ack@90> \* The program of an end in Closes closes its stream when its socket has
// TLA-ack@90> \* an ACK of every octet, as Conn does. One in Early may close it sooner.
// TLA-ack@90> Ready(e, k) == e \in Closes /\ k # Gone /\ (k.una = Data[e] \/ e \in Early)
// TLA-ack@90> Close(e) == Ready(e, s.sock[e]) /\ s' \in Does(s, e, Shuts(s.sock[e]))
// TLA-ack@90> \* The program of an end in Aborts may abort the connection at any time
// TLA-ack@90> \* before it has ended, with abort or with abort_with_resets. No fairness
// TLA-ack@90> \* asks it to.
// TLA-ack@90> Abort(e) == e \in Aborts /\ s' \in Does(s, e, Aborted(s.sock[e]) \cup Forsook(e, s.sock[e]))
// TLA-ack@90> \* A remote that is any TCP sends any segment of the kind that the model
// TLA-ack@90> \* has: octets of its stream, a FIN after them if it is in Closes, an ACK
// TLA-ack@90> \* and a window. After its FIN, it sends an ACK that is numbered there.
// TLA-ack@90> \* An ACK one below una stands for each older one that the socket
// TLA-ack@90> \* ignores. An ACK that is older than una by one more than widest stands
// TLA-ack@90> \* for each that it does not, where the numbers go that far. An ACK one
// TLA-ack@90> \* beyond the stream of the socket stands for each further one. A window
// TLA-ack@90> \* is a count of the units of the remote. The widest is wider than all
// TLA-ack@90> \* that the socket has to send, and it stands for each wider one.
// TLA-ack@90> Any(e, k) ==
// TLA-ack@90>   LET o == Other(e)
// TLA-ack@90>       wins == {n * Unit[o] : n \in 0..(Data[e] \div Unit[o] + 1)}
// TLA-ack@90>       acks == IF k = Gone THEN 0..(Data[e] + 1)
// TLA-ack@90>               ELSE Less(k.una, 1)..(Stream(e, k) + 1) \cup IF k.una > k.widest THEN {k.una - k.widest - 1} ELSE {}
// TLA-ack@90>       fins == IF o \in Closes THEN BOOLEAN ELSE {FALSE}
// TLA-ack@90>       after == IF o \in Closes THEN 1 ELSE 0
// TLA-ack@90>   IN {g \in [seq : 0..(Data[o] + after), len : 0..Data[o], fin : fins, ack : acks, win : wins, rst : {FALSE}] :
// TLA-ack@90>         IF g.fin THEN g.seq + g.len = Data[o]
// TLA-ack@90>         ELSE g.seq + g.len <= Data[o] + (IF g.len = 0 THEN after ELSE 0)}
// TLA-ack@90>      \cup {Reset(n) : n \in 0..(Data[o] + after + 1)}
// TLA-ack@90> \* A segment may arrive at the socket of end e now if it is the oldest of
// TLA-ack@90> \* those on their way from a socket, or if it comes from any TCP. While
// TLA-ack@90> \* the path may carry more segments past older ones, any segment on its
// TLA-ack@90> \* way may arrive. At(e) is the places on the path of those that may
// TLA-ack@90> \* arrive from a socket, and Off(e, i) is the state with the segment at
// TLA-ack@90> \* place i off the path.
// TLA-ack@90> CanSwap(t) == t.swapped < Swaps
// TLA-ack@90> At(e) ==
// TLA-ack@90>   LET way == s.way[Other(e)]
// TLA-ack@90>   IN IF way = <<>> THEN {} ELSE IF CanSwap(s) THEN 1..Len(way) ELSE {1}
// TLA-ack@90> Off(e, i) ==
// TLA-ack@90>   LET way == s.way[Other(e)]
// TLA-ack@90>   IN [s EXCEPT !.way[Other(e)] = SubSeq(way, 1, i - 1) \o SubSeq(way, i + 1, Len(way)),
// TLA-ack@90>                !.swapped = IF i > 1 THEN @ + 1 ELSE @]
// TLA-ack@90> Arriving(e) ==
// TLA-ack@90>   IF Other(e) \notin Sockets THEN Any(e, s.sock[e]) ELSE {s.way[Other(e)][i] : i \in At(e)}
// TLA-ack@90> Deliver(e) ==
// TLA-ack@90>   IF Other(e) \notin Sockets
// TLA-ack@90>   THEN \E g \in Arriving(e) : s' \in Does(s, e, Takes(e, s.sock[e], g))
// TLA-ack@90>   ELSE \E i \in At(e) : s' \in Does(Off(e, i), e, Takes(e, s.sock[e], s.way[Other(e)][i]))
// TLA-ack@90> \* The program of an end in Reads reads all that its socket has taken.
// TLA-ack@90> Drains(e, k) == IF e \in Reads /\ k # Gone /\ Got(e, k) > k.read THEN {Quiet([k EXCEPT !.read = Got(e, k)])} ELSE {}
// TLA-ack@90> Read(e) == s' \in Does(s, e, Drains(e, s.sock[e]))
// TLA-ack@90> Next == \E e \in Sockets : \/ Dispatch(e) \/ Timer(e) \/ Keep(e) \/ Tick(e) \/ Deliver(e)
// TLA-ack@90>                            \/ Read(e) \/ Close(e) \/ Abort(e) \/ TimeOut(e)
// TLA-ack@90> \* A socket that has cause to send is dispatched, the path delivers what
// TLA-ack@90> \* it carries, and a program that reads does read, as one that closes
// TLA-ack@90> \* does close. A timeout that can expire does. Either the path lets no
// TLA-ack@90> \* timer expire from some time on, or a timer that could expire again
// TLA-ack@90> \* and again does expire, though the path is busy in between, and no
// TLA-ack@90> \* socket stays in the second after a challenge ACK from some time on.
// TLA-ack@90> \*
// TLA-ack@90> \* That last part asks what SF_s(Tick(e)) asks of each socket: Tick can
// TLA-ack@90> \* end that second each time that the path lets a timer expire, and no
// TLA-ack@90> \* other step ends it. TLC divides the fairness into the ways in which it
// TLA-ack@90> \* can hold, and goes over the states once for each. Here there are five:
// TLA-ack@90> \* the path lets no timer expire from some time on, or each SF_s(Timer(e))
// TLA-ack@90> \* holds in one of its two ways. Written as SF_s(Timer(e)) and
// TLA-ack@90> \* SF_s(Tick(e)) for each socket, the fairness has sixteen.
// TLA-ack@90> Spec == /\ Init /\ [][Next]_s
// TLA-ack@90>         /\ \A e \in Sockets : /\ WF_s(Due(e, s.sock[e]) /\ Dispatch(e)) /\ WF_s(Deliver(e))
// TLA-ack@90>                               /\ WF_s(Read(e)) /\ WF_s(Close(e)) /\ WF_s(TimeOut(e))
// TLA-ack@90>         /\ \/ <>[]~CanExpire(s)
// TLA-ack@90>            \/ \A e \in Sockets : SF_s(Timer(e)) /\ []<>~Hushed(s.sock[e])
// TLA-ack@90>
// TLA-ack@90> \* The numbers of a socket are in order, and it has sent nothing beyond
// TLA-ack@90> \* its stream. The window that it was told of is no wider than widest. A
// TLA-ack@90> \* socket has taken no octet beyond its buffer, and none beyond the edge
// TLA-ack@90> \* of the window that it remembers. Each window that it told of fits in
// TLA-ack@90> \* its buffer, and in one number more once it has taken the FIN, which
// TLA-ack@90> \* has no room in the buffer. A socket holds only octets that are beyond
// TLA-ack@90> \* the one that it expects, that its buffer has room for, and that the
// TLA-ack@90> \* stream of the remote has. It has taken the FIN of the remote in the
// TLA-ack@90> \* states that RFC 9293 has for that, and the remote has acknowledged its
// TLA-ack@90> \* own FIN in the states that RFC 9293 has for that. The rest is of two
// TLA-ack@90> \* sockets whose connection has not ended. The remote has taken what the
// TLA-ack@90> \* socket knows to be acknowledged. A socket has taken no octet beyond
// TLA-ack@90> \* every window that it told of, and holds none that the remote has not
// TLA-ack@90> \* sent. No ACK on the path is of a number beyond the stream of the
// TLA-ack@90> \* remote, and none is older than one that has arrived, until the path has
// TLA-ack@90> \* carried a segment past an older one. No socket takes the ACK of a reset,
// TLA-ack@90> \* and a reset of the interface has none.
// TLA-ack@90> Sound == \A e \in Sockets :
// TLA-ack@90>   LET k == s.sock[e]
// TLA-ack@90>   IN /\ k # Gone =>
// TLA-ack@90>           /\ k.una <= k.nxt /\ k.nxt <= k.max /\ k.max <= Stream(e, k) /\ k.win <= k.widest
// TLA-ack@90>           /\ k.read <= Got(e, k) /\ Got(e, k) <= k.read + Room[e] /\ Got(e, k) <= Max(k.told, k.far)
// TLA-ack@90>           /\ k.far <= k.read + Room[e] + (k.rcv - Got(e, k))
// TLA-ack@90>           /\ \A n \in k.held : n > k.rcv /\ n < k.read + Room[e] /\ n < Data[Other(e)]
// TLA-ack@90>           /\ k.state # "closed" =>
// TLA-ack@90>                /\ k.rcv > Data[Other(e)] <=> k.state \in {"close-wait", "closing", "last-ack", "time-wait"}
// TLA-ack@90>                /\ k.una > Data[e] <=> k.state \in {"fin-wait-2", "time-wait"}
// TLA-ack@90>      /\ Other(e) \in Sockets /\ s.sock[Other(e)] # Gone =>
// TLA-ack@90>           LET o == s.sock[Other(e)]
// TLA-ack@90>           IN /\ k # Gone => k.una <= o.rcv /\ Got(e, k) <= k.far /\ \A n \in k.held : n < o.max
// TLA-ack@90>              /\ \A i \in 1..Len(s.way[e]) :
// TLA-ack@90>                   LET g == s.way[e][i]
// TLA-ack@90>                   IN ~g.rst => (g.ack <= Stream(Other(e), o) /\ (s.swapped = 0 => g.ack >= o.una))
// TLA-ack@90> \* Numbered, Within, Near, Acknowledged, Ended, Clean and Reaped are of
// TLA-ack@90> \* two sockets, and a configuration that has one leaves them out. The
// TLA-ack@90> \* first three are of two sockets whose connection has not ended.
// TLA-ack@90> Live(e) == s.sock[e] # Gone /\ s.sock[Other(e)] # Gone
// TLA-ack@90> \*
// TLA-ack@90> \* An ACK that a socket would send now is numbered no more than one below
// TLA-ack@90> \* the octet that the remote expects. The remote processes no ACK that is
// TLA-ack@90> \* numbered lower.
// TLA-ack@90> Numbered == \A e \in Ends : Live(e) => s.sock[Other(e)].rcv <= Number(e, s.sock[e]) + 1
// TLA-ack@90> \* No socket has sent an octet beyond every window that the remote told
// TLA-ack@90> \* of. A FIN is no octet, and a socket sends it whatever the window.
// TLA-ack@90> Within == \A e \in Ends : Live(e) => Min(s.sock[e].max, Data[e]) <= s.sock[Other(e)].far
// TLA-ack@90> \* A socket has sent less than a unit of the remote's window beyond the
// TLA-ack@90> \* window that it knows of. The deviation "ack-number" rests on that. A
// TLA-ack@90> \* FIN is not counted.
// TLA-ack@90> Near == \A e \in Ends : LET k == s.sock[e] IN Live(e) => Min(k.max, Data[e]) < k.una + k.win + Unit[Other(e)]
// TLA-ack@90> \* A socket has a timer for what it waits for. The retransmission timer
// TLA-ack@90> \* runs only while octets or the FIN are in flight. The timer of the
// TLA-ack@90> \* probe runs only while the window is shut, octets are left and none is
// TLA-ack@90> \* in flight. While no timer runs, nothing is in flight, and the socket
// TLA-ack@90> \* knows of a window if it has octets left. Only a socket in TIME-WAIT
// TLA-ack@90> \* has the timer of that state. A socket in CLOSED keeps the timer that
// TLA-ack@90> \* it had, until it waits between two resets.
// TLA-ack@90> Timed == \A e \in Sockets :
// TLA-ack@90>   LET k == s.sock[e]
// TLA-ack@90>   IN k # Gone =>
// TLA-ack@90>        /\ k.timer = "probe" => k.win = 0 /\ k.nxt = k.una /\ k.una < Data[e]
// TLA-ack@90>        /\ k.timer \in {"rto", "fast"} => k.nxt > k.una
// TLA-ack@90>        /\ k.timer = "idle" => k.nxt = k.una /\ (k.una < Data[e] => k.win > 0)
// TLA-ack@90>        /\ k.state # "closed" => (k.timer = "close" <=> k.state = "time-wait")
// TLA-ack@90>        /\ k.timer = "gap" => k.state = "closed" /\ k.rsts # <<>>
// TLA-ack@90> \* In the end, and from then on, each socket has an ACK of every octet
// TLA-ack@90> \* that the remote told of a window for. That is every octet where the
// TLA-ack@90> \* program of the remote reads. Where it does not, that is each octet
// TLA-ack@90> \* before the furthest edge that the remote told of. A socket tells of
// TLA-ack@90> \* its window in units, so that edge can be short of where the buffer
// TLA-ack@90> \* ends, by less than a unit. A socket whose program closes its stream
// TLA-ack@90> \* has an ACK of its FIN too, once it has one of every octet. A socket
// TLA-ack@90> \* whose connection has ended has nothing left to wait for. Where no end
// TLA-ack@90> \* aborts the connection and no timeout expires, its remote has taken all
// TLA-ack@90> \* that it had, as it ends only once the remote has taken its FIN.
// TLA-ack@90> Goal(e) ==
// TLA-ack@90>   LET data == IF Other(e) \in Reads \/ s.sock[Other(e)] = Gone THEN Data[e]
// TLA-ack@90>               ELSE Min(Data[e], s.sock[Other(e)].far)
// TLA-ack@90>   IN IF e \in Closes /\ data = Data[e] THEN Data[e] + 1 ELSE data
// TLA-ack@90> Acknowledged == <>[](\A e \in Ends : s.sock[e] = Gone \/ s.sock[e].una >= Goal(e))
// TLA-ack@90> \* In the end, the connection of each socket has ended, where the program
// TLA-ack@90> \* of each end closes its stream and the remote can take all of it.
// TLA-ack@90> Ended == <>[](\/ \A e \in Ends : s.sock[e] = Gone
// TLA-ack@90>               \/ \E e \in Ends : e \notin Closes \/ Goal(e) <= Data[e])
// TLA-ack@90> \* The connection of a socket ends only once the socket has the FIN of
// TLA-ack@90> \* the remote and has sent its own: from CLOSING, LAST-ACK or TIME-WAIT.
// TLA-ack@90> \* A reset ends one in CLOSING or LAST-ACK where TIME-WAIT of the remote
// TLA-ack@90> \* is over before the socket has the last ACK.
// TLA-ack@90> Clean == [][\A e \in Ends : s.sock[e] # Gone /\ s'.sock[e] = Gone => s.sock[e].state \in {"closing", "last-ack", "time-wait"}]_s
// TLA-ack@90> \* A socket that has a timeout is gone in the end, once its remote is.
// TLA-ack@90> Reaped == \A e \in {d \in Timeouts : Other(d) \in Sockets} : s.sock[Other(e)] = Gone ~> s.sock[e] = Gone
// TLA-ack@90> \* Steps is what a test of real sockets asks of the model in a state,
// TLA-ack@90> \* and "tools/tla values" has TLC write it. Each element has the constants
// TLA-ack@90> \* of its configuration, so one file holds the elements of them all.
// TLA-ack@90> Sizes == [data |-> Data, room |-> Room, unit |-> Unit, mss |-> Mss, haste |-> Haste,
// TLA-ack@90>           losses |-> Losses, reads |-> Reads, sockets |-> Sockets, closes |-> Closes,
// TLA-ack@90>           swaps |-> Swaps, early |-> Early, keeps |-> Keeps, aborts |-> Aborts,
// TLA-ack@90>           timeouts |-> Timeouts, fault |-> Fault]
// TLA-ack@90> \* A dispatched socket may have no cause to send. It may then send nothing.
// TLA-ack@90> Idles(e, k) == IF Due(e, k) THEN {} ELSE {Quiet(k)}
// TLA-ack@90> \* Of(e) has one element for each step that the socket of end e may take
// TLA-ack@90> \* now, and each element names that step and the end. The ends of a
// TLA-ack@90> \* configuration can differ in their sizes, and a socket of one end then
// TLA-ack@90> \* does what a socket of the other does not. outs is each outcome that
// TLA-ack@90> \* the model allows of the step, and a step has an element where the
// TLA-ack@90> \* model allows one. So a timer has an element if it runs, a tick if the
// TLA-ack@90> \* socket is in that second, a read if the program reads and has an
// TLA-ack@90> \* octet to read, and a close if the program closes its stream now, as
// TLA-ack@90> \* Ready says. An abort has an element if the program may abort the
// TLA-ack@90> \* connection, and a timeout if the socket has one. The timer of a
// TLA-ack@90> \* keep-alive runs where no other does, and its step is that of the
// TLA-ack@90> \* timer. A timer that runs has its element in each state, but for the
// TLA-ack@90> \* timer of TIME-WAIT, which has one only where the socket has nothing to
// TLA-ack@90> \* send. That second and a timeout have their elements in each state too.
// TLA-ack@90> \* The model lets them end only where CanExpire holds, and a timeout only
// TLA-ack@90> \* where Silent holds too, which Path says.
// TLA-ack@90> \*   new       the socket when the handshake is over
// TLA-ack@90> \*   dispatch  the socket is dispatched
// TLA-ack@90> \*   timer     its timer expires
// TLA-ack@90> \*   tick      the second after its challenge ACK is over
// TLA-ack@90> \*   read      its program reads
// TLA-ack@90> \*   close     its program closes its stream
// TLA-ack@90> \*   abort     its program aborts the connection
// TLA-ack@90> \*   reset     its program aborts it with abort_with_resets
// TLA-ack@90> \*   timeout   its timeout expires
// TLA-ack@90> \*   deliver   the segment g arrives, which is one of Arriving(e)
// TLA-ack@90> Of(e) ==
// TLA-ack@90>   LET k == s.sock[e]
// TLA-ack@90>       Step(act, outs) == IF outs = {} THEN {} ELSE {[c |-> Sizes, act |-> act, e |-> e, k |-> k, outs |-> outs]}
// TLA-ack@90>   IN {[c |-> Sizes, act |-> "new", e |-> e, k |-> New(e)]}
// TLA-ack@90>      \cup Step("dispatch", Dispatches(e, k) \cup Idles(e, k))
// TLA-ack@90>      \cup Step("timer", Fires(e, k) \cup KeepsAlive(e, k))
// TLA-ack@90>      \cup Step("tick", Ticks(k))
// TLA-ack@90>      \cup Step("read", Drains(e, k))
// TLA-ack@90>      \cup (IF Ready(e, k) THEN Step("close", Shuts(k)) ELSE {})
// TLA-ack@90>      \cup (IF e \in Aborts THEN Step("abort", Aborted(k)) ELSE {})
// TLA-ack@90>      \cup (IF e \in Aborts THEN Step("reset", Forsook(e, k)) ELSE {})
// TLA-ack@90>      \cup Step("timeout", TimesOut(e, k))
// TLA-ack@90>      \cup {[c |-> Sizes, act |-> "deliver", e |-> e, k |-> k, g |-> g, outs |-> Takes(e, k, g)] : g \in Arriving(e)}
// TLA-ack@90> \* What the path may do, by what a test sees of it: how many segments are
// TLA-ack@90> \* on their way from each end, how many are lost, and how many it carried
// TLA-ack@90> \* past an older one.
// TLA-ack@90> Path == [c |-> Sizes, act |-> "path", way |-> [e \in Ends |-> Len(s.way[e])], lost |-> s.lost,
// TLA-ack@90>          swapped |-> s.swapped, gone |-> {e \in Sockets : s.sock[e] = Gone},
// TLA-ack@90>          expires |-> CanExpire(s), loses |-> CanLose(s), swaps |-> CanSwap(s),
// TLA-ack@90>          silent |-> {e \in Sockets : Silent(s, e)}]
// TLA-ack@90> Steps == {Path} \cup UNION {Of(e) : e \in Sockets}
//
// The window scale rounds a window down to its unit. In this configuration
// a unit is the whole buffer, which is four octets. So a socket that has
// taken one octet which its program has not read tells of no window, and
// the window of the SYN-ACK is one octet. An end has three octets to send,
// so no buffer fills. The program of each end closes its stream when its
// socket has an ACK of every octet, and the socket then sends a FIN. A
// buffer of two octets is too small: TLC then finds no fault in the
// variants "rewound-number", "shut-number" and "probes-on".
//
// TLA-ack.cfg> SPECIFICATION Spec
// TLA-ack.cfg> CONSTANTS Data = [a |-> 3, b |-> 3]
// TLA-ack.cfg>   Room = [a |-> 4, b |-> 4]
// TLA-ack.cfg>   Unit = [a |-> 4, b |-> 4]
// TLA-ack.cfg>   Mss = 1
// TLA-ack.cfg>   Haste = 1
// TLA-ack.cfg>   Losses = 0
// TLA-ack.cfg>   Swaps = 0
// TLA-ack.cfg>   Reads = {}
// TLA-ack.cfg>   Sockets = {"a", "b"}
// TLA-ack.cfg>   Closes = {"a", "b"}
// TLA-ack.cfg>   Early = {}
// TLA-ack.cfg>   Keeps = {}
// TLA-ack.cfg>   Aborts = {}
// TLA-ack.cfg>   Timeouts = {}
// TLA-ack.cfg>   Fault = "none"
// TLA-ack.cfg> INVARIANTS Sound Numbered Within Near Timed
// TLA-ack.cfg> PROPERTIES Acknowledged Ended Clean
// TLA-ack.cfg> CHECK_DEADLOCK FALSE
//
// A timer expires while a segment is on its way, so that the probes of the
// two ends cross. Each program may close its stream before the remote has
// acknowledged every octet of it, so that a probe and a FIN cross too:
//
// TLA-ack.cfg/crossing> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/crossing> Haste = 2
// TLA-ack.cfg/crossing> Early = {"a", "b"}
//
// A buffer holds two units, so that a socket also tells of a window that
// is less than its room, and not only of none:
//
// TLA-ack.cfg/two-units> Unit = [a |-> 2, b |-> 2]
//
// A window has no scale:
//
// TLA-ack.cfg/unscaled> Unit = [a |-> 1, b |-> 1]
//
// The path may carry a segment past an older one, once:
//
// TLA-ack.cfg/swaps> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/swaps> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/swaps> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/swaps> Swaps = 1
//
// The path may lose a segment as well:
//
// TLA-ack.cfg/swaps-lossy> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/swaps-lossy> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/swaps-lossy> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/swaps-lossy> Losses = 1
// TLA-ack.cfg/swaps-lossy> Swaps = 1
//
// Each socket sends a keep-alive when it has been quiet a while. The
// keep-alive may take the place of an ACK:
//
// TLA-ack.cfg/keeps> Keeps = {"a", "b"}
//
// Each program reads, from a buffer that holds one octet, and no program
// closes its stream. A keep-alive may take the place of a window update:
//
// TLA-ack.cfg/keeps-reading> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/keeps-reading> Room = [a |-> 1, b |-> 1]
// TLA-ack.cfg/keeps-reading> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/keeps-reading> Reads = {"a", "b"}
// TLA-ack.cfg/keeps-reading> Closes = {}
// TLA-ack.cfg/keeps-reading> Keeps = {"a", "b"}
//
// Each socket has a timeout, which ends no connection while the remote
// lasts:
//
// TLA-ack.cfg/timeouts> Timeouts = {"a", "b"}
// TLA-ack.cfg/timeouts> PROPERTIES Acknowledged Ended Clean Reaped
//
// The program of "b" may abort its connection, and the socket of "a" has
// a timeout. A reset then ends a connection in any state:
//
// TLA-ack.cfg/aborts> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/aborts> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/aborts> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/aborts> Aborts = {"b"}
// TLA-ack.cfg/aborts> Timeouts = {"a"}
// TLA-ack.cfg/aborts> PROPERTIES Acknowledged Ended Reaped
//
// Each program may abort its connection, each socket has a timeout, and
// the path may lose a segment, a reset among them:
//
// TLA-ack.cfg/aborts-lossy> Data = [a |-> 1, b |-> 1]
// TLA-ack.cfg/aborts-lossy> Room = [a |-> 1, b |-> 1]
// TLA-ack.cfg/aborts-lossy> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/aborts-lossy> Losses = 1
// TLA-ack.cfg/aborts-lossy> Aborts = {"a", "b"}
// TLA-ack.cfg/aborts-lossy> Timeouts = {"a", "b"}
// TLA-ack.cfg/aborts-lossy> PROPERTIES Acknowledged Ended Reaped
//
// The path may lose two segments:
//
// TLA-ack.cfg/lossy> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/lossy> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/lossy> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/lossy> Losses = 2
//
// Each program reads, from a buffer that holds one octet. No program
// closes its stream:
//
// TLA-ack.cfg/reading> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/reading> Room = [a |-> 1, b |-> 1]
// TLA-ack.cfg/reading> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/reading> Reads = {"a", "b"}
// TLA-ack.cfg/reading> Closes = {}
//
// The same, and the program of "a" closes its stream, so that the FIN
// comes to a socket whose program reads:
//
// TLA-ack.cfg/reading-closes> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/reading-closes> Room = [a |-> 1, b |-> 1]
// TLA-ack.cfg/reading-closes> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/reading-closes> Reads = {"a", "b"}
// TLA-ack.cfg/reading-closes> Closes = {"a"}
//
// Each program reads, from a buffer that holds two octets. A read then
// makes room while an octet is in flight, so that a socket sends an
// update of its window with the number of an ACK that it sent before.
// That is no duplicate ACK. No program closes its stream, which keeps
// the states few:
//
// TLA-ack.cfg/updates> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/updates> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/updates> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/updates> Reads = {"a", "b"}
// TLA-ack.cfg/updates> Closes = {}
//
// A segment can hold all that the window has room for, so one that is
// sent again can have octets that the remote has and octets that it
// lacks. The path may lose a segment. No program reads, and a buffer
// holds two of the three octets of a stream, so no program closes its
// stream:
//
// TLA-ack.cfg/segments> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/segments> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/segments> Mss = 3
// TLA-ack.cfg/segments> Losses = 1
//
// As in "segments", but end "a" has two octets, which fill the buffer of
// "b", and its program may close its stream before they are
// acknowledged. So its FIN can go with them, at the right edge of the
// window, in a segment that is sent again, and "a" then numbers its ACKs
// one beyond that edge. End "b" has nothing to send, and its program
// closes its stream, so that each socket can come to TIME-WAIT:
//
// TLA-ack.cfg/segments-closes> Data = [a |-> 2, b |-> 0]
// TLA-ack.cfg/segments-closes> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/segments-closes> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/segments-closes> Mss = 3
// TLA-ack.cfg/segments-closes> Losses = 1
// TLA-ack.cfg/segments-closes> Early = {"a"}
//
// The path may lose two segments, so that a socket holds octets that came
// out of order. A segment then also brings octets that the socket holds
// already, or octets that end before those. The buffer has three octets,
// and no program closes its stream, which keeps the states few:
//
// TLA-ack.cfg/held> Room = [a |-> 3, b |-> 3]
// TLA-ack.cfg/held> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/held> Losses = 2
// TLA-ack.cfg/held> Closes = {}
//
// The ends have units of different sizes. Each scales the window that it
// tells of by its own unit, and reads the window that the other tells of
// by the unit of the other. The path may lose a segment:
//
// TLA-ack.cfg/scales> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/scales> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/scales> Unit = [a |-> 1, b |-> 2]
// TLA-ack.cfg/scales> Losses = 1
//
// The ends have sizes that a socket of the code has, so that a test of the
// code can begin with a handshake. End "b" has a buffer of RECV_BUF
// octets, of which the window of the SYN-ACK tells only a part. End "a"
// has a buffer of 65536 octets, which has a unit of two octets. A segment
// holds as much as the MSS that the library gives with its MTU. A timer
// expires while a segment is on its way, and the path may lose a segment:
//
// TLA-ack.cfg/handshake> Data = [a |-> 2, b |-> 1]
// TLA-ack.cfg/handshake> Room = [a |-> 65536, b |-> 262144]
// TLA-ack.cfg/handshake> Unit = [a |-> 2, b |-> 8]
// TLA-ack.cfg/handshake> Mss = 1380
// TLA-ack.cfg/handshake> Haste = 2
// TLA-ack.cfg/handshake> Losses = 1
//
// Each program may close its stream before the remote has acknowledged
// every octet of it. A FIN can then go with octets, or wait while the
// window is shut. End "a" has two octets to send, and "b" one:
//
// TLA-ack.cfg/early> Data = [a |-> 2, b |-> 1]
// TLA-ack.cfg/early> Early = {"a", "b"}
//
// End "a" is any TCP, and the socket of "b" took the connection from it.
// The SYN-ACK of "b" told of fewer octets than its buffer holds, and the
// code reads that window by the unit of later segments. So the window
// that "b" remembers ends beyond its buffer until "b" sends a segment.
// End "a" sends octets there and beyond the window, and it takes its
// window back. No program closes its stream:
//
// TLA-ack.cfg/any-a> Data = [a |-> 5, b |-> 0]
// TLA-ack.cfg/any-a> Room = [a |-> 1, b |-> 4]
// TLA-ack.cfg/any-a> Unit = [a |-> 1, b |-> 2]
// TLA-ack.cfg/any-a> Sockets = {"b"}
// TLA-ack.cfg/any-a> Closes = {}
// TLA-ack.cfg/any-a> INVARIANTS Sound Timed
// TLA-ack.cfg/any-a> PROPERTIES
//
// End "a" is any TCP, and sends a FIN where it likes. The socket of "b"
// has nothing to send, and its program closes its stream at once. So the
// socket meets each segment that "a" may send in FIN-WAIT-1 and
// FIN-WAIT-2, and a FIN that comes beyond its window:
//
// TLA-ack.cfg/any-fin> Data = [a |-> 3, b |-> 0]
// TLA-ack.cfg/any-fin> Room = [a |-> 1, b |-> 2]
// TLA-ack.cfg/any-fin> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/any-fin> Sockets = {"b"}
// TLA-ack.cfg/any-fin> INVARIANTS Sound Timed
// TLA-ack.cfg/any-fin> PROPERTIES
//
// As in "any-fin", but the buffer of "b" holds all the octets of "a". So
// the socket takes the FIN of "a" and meets each segment in CLOSING and
// TIME-WAIT, and a FIN at the edge of its window after a hole:
//
// TLA-ack.cfg/any-whole> Data = [a |-> 2, b |-> 0]
// TLA-ack.cfg/any-whole> Room = [a |-> 1, b |-> 2]
// TLA-ack.cfg/any-whole> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/any-whole> Sockets = {"b"}
// TLA-ack.cfg/any-whole> INVARIANTS Sound Timed
// TLA-ack.cfg/any-whole> PROPERTIES
//
// End "b" is any TCP, and has units of two octets. When it takes its
// window back by one octet, the socket of "a" numbers a segment that has
// no data from max, and when by two, from nxt. End "b" also sends an
// octet with an ACK that is new, with one that is older than una, and
// with one that is older than una by more than the widest window that
// it told of. The program of "a" closes its stream when its octets are
// acknowledged, and "b" sends no FIN:
//
// TLA-ack.cfg/any-b> Data = [a |-> 2, b |-> 1]
// TLA-ack.cfg/any-b> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/any-b> Unit = [a |-> 1, b |-> 2]
// TLA-ack.cfg/any-b> Sockets = {"a"}
// TLA-ack.cfg/any-b> Closes = {"a"}
// TLA-ack.cfg/any-b> INVARIANTS Sound Timed
// TLA-ack.cfg/any-b> PROPERTIES
//
// Each of these variants is the copy without a deviation, or without a
// part of one, and the model finds the fault in each. No program closes
// its stream in the first six, which keeps their states few. A
// retransmission timeout moves back the number of an ACK that has no data,
// and the path may lose a segment
// (`flights_whose_acks_are_lost_both_ways_are_acknowledged`):
//
// TLA-ack.cfg/rewound-number!Acknowledged> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/rewound-number!Acknowledged> Losses = 1
// TLA-ack.cfg/rewound-number!Acknowledged> Closes = {}
// TLA-ack.cfg/rewound-number!Acknowledged> Fault = "rewound number"
//
// A socket that waits to probe numbers such an ACK from the octet of its
// probe, however near the highest number sent is, and the path may lose
// a segment. The model found this, and the two ends then wait for each
// other for good
// (`bytes_past_a_window_that_its_unit_shut_are_acknowledged`):
//
// TLA-ack.cfg/shut-number!Acknowledged> Losses = 1
// TLA-ack.cfg/shut-number!Acknowledged> Closes = {}
// TLA-ack.cfg/shut-number!Acknowledged> Fault = "shut number"
//
// An ACK is not processed if it is numbered from the right edge of the
// window (`peers_that_fill_each_window_take_each_other_s_acks`):
//
// TLA-ack.cfg/strict-edge!Acknowledged> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/strict-edge!Acknowledged> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/strict-edge!Acknowledged> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/strict-edge!Acknowledged> Losses = 2
// TLA-ack.cfg/strict-edge!Acknowledged> Closes = {}
// TLA-ack.cfg/strict-edge!Acknowledged> Fault = "strict edge"
//
// An ACK that is numbered one below the window is not processed
// (`window_probes_that_cross_are_acknowledged`):
//
// TLA-ack.cfg/deaf-below!Acknowledged> Data = [a |-> 2, b |-> 2]
// TLA-ack.cfg/deaf-below!Acknowledged> Haste = 2
// TLA-ack.cfg/deaf-below!Acknowledged> Closes = {}
// TLA-ack.cfg/deaf-below!Acknowledged> Fault = "deaf below"
//
// A fast retransmission sends octets for the first time. The sizes are
// those of "segments"
// (`a_fast_retransmission_has_no_bytes_that_were_not_sent`):
//
// TLA-ack.cfg/sends-anew!Within> Room = [a |-> 2, b |-> 2]
// TLA-ack.cfg/sends-anew!Within> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/sends-anew!Within> Mss = 3
// TLA-ack.cfg/sends-anew!Within> Losses = 1
// TLA-ack.cfg/sends-anew!Within> Closes = {}
// TLA-ack.cfg/sends-anew!Within> Fault = "sends anew"
//
// The timer of the probe runs on when the last octet is acknowledged. The
// model found this too
// (`an_end_whose_last_byte_probed_a_shut_window_hears_its_peer`):
//
// TLA-ack.cfg/probes-on!Timed> Closes = {}
// TLA-ack.cfg/probes-on!Timed> Fault = "probes on"
//
// A fast retransmission sends nothing while the FIN is alone in flight,
// and no timer runs then (`test_fast_retransmit_fin_alone`):
//
// TLA-ack.cfg/lone-fin!Timed> Fault = "lone fin"
//
// A socket takes the FIN of a segment that it cut at the edge of the
// window. End "a" is any TCP, as in "any-fin"
// (`test_fin_of_segment_cut_at_window_edge_is_ignored`):
//
// TLA-ack.cfg/cut-fin!Sound> Data = [a |-> 3, b |-> 0]
// TLA-ack.cfg/cut-fin!Sound> Room = [a |-> 1, b |-> 2]
// TLA-ack.cfg/cut-fin!Sound> Unit = [a |-> 1, b |-> 1]
// TLA-ack.cfg/cut-fin!Sound> Sockets = {"b"}
// TLA-ack.cfg/cut-fin!Sound> Fault = "cut fin"
//
// A window probe of the last octet has the FIN too. Each program may close
// its stream early, as in "early"
// (`test_zero_window_probes_of_the_last_octet_cross`):
//
// TLA-ack.cfg/fin-on-probe!Numbered> Data = [a |-> 2, b |-> 1]
// TLA-ack.cfg/fin-on-probe!Numbered> Early = {"a", "b"}
// TLA-ack.cfg/fin-on-probe!Numbered> Fault = "fin on probe"
//
// The variants above are small, so that a laptop checks them in a few
// minutes, and each is there for one thing that the configuration lacks.
// A large variant has several of those things at once, and TLC finds
// between one and five million states in each. More haste, more losses
// and longer segments take no step away: a timer may still wait, the
// path may still lose nothing, and a segment may still be short. No
// program closes its stream in the first eight, since a FIN makes the
// states several times as many.
//
// A unit is the whole buffer, as in the configuration. A timer expires
// while a segment is on its way, the path may lose a segment, and a
// segment can hold all that an end has to send:
//
// TLA-ack.large/coarse> Mss = 3
// TLA-ack.large/coarse> Haste = 2
// TLA-ack.large/coarse> Losses = 1
// TLA-ack.large/coarse> Closes = {}
//
// The same, and a window has no scale:
//
// TLA-ack.large/fine> Unit = [a |-> 1, b |-> 1]
// TLA-ack.large/fine> Mss = 3
// TLA-ack.large/fine> Haste = 2
// TLA-ack.large/fine> Losses = 1
// TLA-ack.large/fine> Closes = {}
//
// The same, and a buffer holds two units:
//
// TLA-ack.large/halves> Unit = [a |-> 2, b |-> 2]
// TLA-ack.large/halves> Mss = 3
// TLA-ack.large/halves> Haste = 2
// TLA-ack.large/halves> Losses = 1
// TLA-ack.large/halves> Closes = {}
//
// Each end has four octets to send, and a buffer of one unit that holds
// them. A segment can hold them all, and the path may lose a segment. A
// timer expires only while no segment is on its way:
//
// TLA-ack.large/four> Data = [a |-> 4, b |-> 4]
// TLA-ack.large/four> Mss = 4
// TLA-ack.large/four> Losses = 1
// TLA-ack.large/four> Closes = {}
//
// One program reads, from a buffer that holds less than the remote has to
// send, so the window of that end opens again and the other stays shut. A
// segment can fill such a buffer, which is one unit. A timer expires
// while a segment is on its way, and the path may lose a segment. The two
// ends know of different windows when the handshake is over, so there is
// a variant for each:
//
// TLA-ack.large/a-reads> Room = [a |-> 2, b |-> 2]
// TLA-ack.large/a-reads> Unit = [a |-> 2, b |-> 2]
// TLA-ack.large/a-reads> Mss = 2
// TLA-ack.large/a-reads> Haste = 2
// TLA-ack.large/a-reads> Losses = 1
// TLA-ack.large/a-reads> Reads = {"a"}
// TLA-ack.large/a-reads> Closes = {}
//
// TLA-ack.large/b-reads> Room = [a |-> 2, b |-> 2]
// TLA-ack.large/b-reads> Unit = [a |-> 2, b |-> 2]
// TLA-ack.large/b-reads> Mss = 2
// TLA-ack.large/b-reads> Haste = 2
// TLA-ack.large/b-reads> Losses = 1
// TLA-ack.large/b-reads> Reads = {"b"}
// TLA-ack.large/b-reads> Closes = {}
//
// Each program reads, from such a buffer. The path loses nothing, and a
// timer expires only while no segment is on its way:
//
// TLA-ack.large/both-read> Room = [a |-> 2, b |-> 2]
// TLA-ack.large/both-read> Unit = [a |-> 2, b |-> 2]
// TLA-ack.large/both-read> Mss = 2
// TLA-ack.large/both-read> Reads = {"a", "b"}
// TLA-ack.large/both-read> Closes = {}
//
// Each program reads, from a buffer that holds one octet. A timer expires
// while a segment is on its way, and the path may lose a segment:
//
// TLA-ack.large/one-octet> Room = [a |-> 1, b |-> 1]
// TLA-ack.large/one-octet> Unit = [a |-> 1, b |-> 1]
// TLA-ack.large/one-octet> Haste = 2
// TLA-ack.large/one-octet> Losses = 1
// TLA-ack.large/one-octet> Reads = {"a", "b"}
// TLA-ack.large/one-octet> Closes = {}
//
// Each program closes its stream early, on a path that may lose two
// segments. So a FIN can go at the edge of a window after octets that are
// lost:
//
// TLA-ack.large/lossy-early> Data = [a |-> 2, b |-> 2]
// TLA-ack.large/lossy-early> Room = [a |-> 2, b |-> 2]
// TLA-ack.large/lossy-early> Unit = [a |-> 1, b |-> 1]
// TLA-ack.large/lossy-early> Losses = 2
// TLA-ack.large/lossy-early> Early = {"a", "b"}
//
// In that variant, an ACK is not processed if it is numbered one beyond
// the right edge of the window, after a FIN at the edge. The model found
// this (`test_fins_at_the_edge_of_each_window_after_a_loss`):
//
// TLA-ack.large/short-edge!Acknowledged> Data = [a |-> 2, b |-> 2]
// TLA-ack.large/short-edge!Acknowledged> Room = [a |-> 2, b |-> 2]
// TLA-ack.large/short-edge!Acknowledged> Unit = [a |-> 1, b |-> 1]
// TLA-ack.large/short-edge!Acknowledged> Losses = 2
// TLA-ack.large/short-edge!Acknowledged> Early = {"a", "b"}
// TLA-ack.large/short-edge!Acknowledged> Fault = "short edge"
//
// The program of "b" may abort its connection, and the socket of "a" has
// a timeout, in the sizes of the configuration:
//
// TLA-ack.large/aborts-wide> Aborts = {"b"}
// TLA-ack.large/aborts-wide> Timeouts = {"a"}
// TLA-ack.large/aborts-wide> PROPERTIES Acknowledged Ended Reaped

/// The resets of a close, which Sock::reset counts. They say how long the
/// tunnel serves on after them.
#[derive(Debug, Default)]
pub struct Resets {
    /// How many connections were reset.
    made: usize,
    /// A connection was reset at SND.UNA too, which was below SND.NXT.
    unacked: bool,
    /// The largest smoothed round-trip time of those connections. One that
    /// had no such time counts as long, if it was reset at SND.UNA too.
    rtt: Duration,
}

impl Resets {
    /// Counts the reset of a connection: whether a reset was at SND.UNA,
    /// and the round-trip time that the socket had measured.
    pub fn count(&mut self, unacked: bool, rtt: Option<Duration>) {
        self.made += 1;
        self.unacked |= unacked;
        let rtt = match rtt {
            Some(rtt) => rtt,
            None if unacked => HOLD_MOST,
            None => Duration::ZERO,
        };
        self.rtt = self.rtt.max(rtt);
    }

    /// Says how long the tunnel serves on after the resets: twice the
    /// largest round-trip time, from HOLD_LEAST to HOLD_MOST. There is no
    /// hold if each connection had all that it sent acknowledged. The peer
    /// then expects SND.NXT, as long as it has not reset the connection,
    /// and takes the reset there.
    pub fn hold(&self) -> Option<Duration> {
        self.unacked.then(|| (2 * self.rtt).clamp(HOLD_LEAST, HOLD_MOST))
    }
}

/// The stream to the peer, as carry sees it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Up {
    /// The socket takes bytes for the peer.
    Open,
    /// Our FIN is queued, and the peer has yet to acknowledge it.
    Ending,
    /// The peer has acknowledged our FIN, or the connection was reset or
    /// timed out. Nothing more is sent but a last ACK or a reset.
    Ended,
}

/// A handshake, as step sees it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Opening {
    /// The handshake is not over.
    Pending,
    /// The connection is established, or was and has gone further.
    Done,
    /// The peer refused or reset the connection, or it timed out.
    Failed,
}

/// What moves bytes into the socket or out of it says how many it moved.
pub trait Moved {
    fn bytes(&self) -> usize;
}

/// carry makes these calls on a socket, and no others. Sock has them for
/// smoltcp's socket. A test in conn.rs has them for a socket that is the
/// record of the module "sock", and so holds carry to the model.
pub trait SockCalls {
    fn up(&self) -> Up;
    fn down_open(&self) -> bool;
    fn has_room(&self) -> bool;
    fn fill<R: Moved>(&mut self, read: impl FnOnce(&mut [u8]) -> R) -> Option<R>;
    fn all_acknowledged(&self) -> bool;
    fn end(&mut self);
    fn holds(&self) -> bool;
    fn drain<R: Moved>(&mut self, write: impl FnOnce(&[u8]) -> R) -> Option<R>;
}

/// One connection's socket, with the bytes that were taken out of it for
/// Ruby before smoltcp could clear them.
pub struct Sock<'a> {
    s: &'a mut Socket,
    tail: &'a mut VecDeque<u8>,
}

impl<'a> Sock<'a> {
    /// Makes a socket with the settings that this contract rests on.
    fn make() -> Socket {
        let mut s = Socket::new(tcp::SocketBuffer::new(vec![0; RECV_BUF]), tcp::SocketBuffer::new(vec![0; SEND_BUF]));
        s.set_timeout(Some(SDuration::from_millis(TCP_TIMEOUT.as_millis() as u64)));
        s.set_keep_alive(Some(SDuration::from_millis(KEEP_ALIVE.as_millis() as u64)));
        // The socket pair has already gathered what Ruby wrote, and a key
        // typed into an interactive session must not wait for an ACK.
        s.set_nagle_enabled(false);
        // smoltcp has no congestion control unless one is chosen: it sends
        // as much as the peer's window takes, whatever the path can carry.
        s.set_congestion_control(tcp::CongestionControl::Cubic);
        s.set_min_rto(SDuration::from_millis(MIN_RTO.as_millis() as u64));
        // The socket sends an ACK in the turn in which it comes to owe
        // it. smoltcp would else delay the ACK for up to 10 ms, and the
        // socket of a connection that has ended would have to stay as
        // long, to send its last one. The loop has the sockets send once
        // in a turn, so one ACK answers all that the turn took in
        // (`a_connection_that_ends_sends_its_last_ack_in_the_same_turn`).
        s.set_ack_delay(None);
        s
    }

    /// Makes a socket that begins a connection to a port of a peer, from
    /// a local port, at the number that isn.rs gives with the stack's key.
    /// smoltcp refuses the unspecified address, and none is made then.
    pub fn connecting(cx: &mut Context, key: &isn::Key, addr: IpAddr, port: u16, local: u16) -> Option<Socket> {
        let mut s = Sock::make();
        s.set_isn_generator(Some(isn::generate));
        let from = IpListenEndpoint { addr: None, port: local };
        isn::lend(key, || s.connect(cx, (IpAddress::from(addr), port), from)).ok()?;
        Some(s)
    }

    /// Makes a socket that listens on a port. It takes one connection:
    /// smoltcp keeps no queue of them.
    pub fn listening(port: u16) -> Option<Socket> {
        let mut s = Sock::make();
        s.listen(port).ok()?;
        Some(s)
    }

    /// Says whether a socket listens still. One that has taken a SYN does
    /// not, unless its peer reset the handshake: smoltcp has such a
    /// socket listen again
    /// (`a_socket_whose_handshake_was_reset_takes_no_other_syn`).
    pub fn listens(s: &Socket) -> bool {
        s.state() == tcp::State::Listen
    }

    /// Says whether a socket has the connection between these two ends. A
    /// socket that listens has none.
    pub fn has(s: &Socket, from: SocketAddr, to: SocketAddr) -> bool {
        !Sock::listens(s)
            && s.remote_endpoint() == Some(IpEndpoint::from(from))
            && s.local_endpoint() == Some(IpEndpoint::from(to))
    }

    /// Returns the peer's end of a connection. A socket that has yet to
    /// take a SYN has none, and neither has one that is cut and has sent
    /// what it owed.
    pub fn peer(s: &Socket) -> Option<IpEndpoint> {
        s.remote_endpoint()
    }

    // TLA-sock> \* Sock::abort. A socket whose two streams have ended has no peer to
    // TLA-sock> \* reset: the connection is cut already, or the peer has acknowledged our
    // TLA-sock> \* FIN and has ended its own stream. The abort cuts such a connection all
    // TLA-sock> \* the same, so that what the socket holds for Ruby may go.
    // TLA-sock> Abort(k) == [Cut(k) EXCEPT !.owed = IF k.up = "ended" /\ ~k.down THEN @ ELSE "rst"]
    /// Cuts the connection, and has the socket reset the peer. A socket
    /// whose two streams have ended is left as it is, as Linux sends no
    /// reset when it closes a TCP socket then, though bytes are unread.
    /// smoltcp has such a socket in TIME-WAIT, where an abort would send a
    /// reset in place of the ACK that the socket may owe. Or it has it in
    /// CLOSED, where an abort changes nothing: the connection is cut, the
    /// peer acknowledged our FIN in LAST-ACK, or TIME-WAIT is over
    /// (`a_connection_whose_two_streams_have_ended_is_not_reset`).
    pub fn abort(s: &mut Socket) {
        if !matches!(s.state(), tcp::State::TimeWait | tcp::State::Closed) {
            s.abort();
        }
    }

    // TLA-sock> \* Sock::reset. A reset at the close of the tunnel goes more than once.
    // TLA-sock> \* A socket whose two streams have ended is left to send what it owed.
    // TLA-sock> Resets(k) == [Cut(k) EXCEPT !.owed = IF k.up = "ended" /\ ~k.down THEN @ ELSE "rsts"]
    /// Cuts the connection as abort does, at the close of the tunnel, and
    /// counts the reset in `book`. `now` is the stack's time. The tunnel
    /// stops soon after, and nothing answers the peer then. A peer such as
    /// Linux takes a reset only at the number that it expects next (RFC
    /// 5961), and answers another with a challenge ACK. So the socket
    /// resets the peer at SND.NXT, and at SND.UNA too where the peer may
    /// have lost what came after it. It sends each of those RESET_COPIES
    /// times, RESET_GAP apart, for a reset that is lost, from the next slot
    /// of the book.
    pub fn reset(s: &mut Socket, now: Duration, book: &mut Resets) {
        if matches!(s.state(), tcp::State::TimeWait | tcp::State::Closed) {
            return;
        }
        let slot = book.made as u32 % RESET_SLOTS;
        let at = now + RESET_GAP * slot / RESET_SLOTS;
        let srtt = s.smoothed_rtt().map(|rtt| Duration::from_micros(rtt.total_micros()));
        let gap = SDuration::from_micros(RESET_GAP.as_micros() as u64);
        let unacked = s.abort_with_resets(RESET_COPIES, gap, SInstant::from_micros(at.as_micros() as i64));
        book.count(unacked, srtt);
    }

    /// Says whether a socket has a packet to send now, or a reset of the
    /// close later. Of a socket whose connection has ended, that is the
    /// reset or the last ACK that it owes the peer. The copy of smoltcp in
    /// vendor has sends_now for this, and the line of the model that goes
    /// with it, and resets_left for the resets that wait for their time.
    pub fn owes(s: &Socket, cx: &mut Context) -> bool {
        s.sends_now(cx) || s.resets_left() > 0
    }

    /// Describes a socket in a few words, for a person: its two ends, its
    /// state as smoltcp names it, and how many bytes it holds each way.
    /// `tail` is how many bytes for Ruby were taken out of it.
    pub fn describe(s: &Socket, tail: usize) -> String {
        let end = |end: Option<IpEndpoint>| end.map_or("-".into(), |end| end.to_string());
        format!(
            "{} to {}: {}, {} bytes to send and {} to give Ruby",
            end(s.local_endpoint()),
            end(s.remote_endpoint()),
            s.state(),
            s.send_queue(),
            s.recv_queue() + tail,
        )
    }

    // TLA-sock> \* Sock::new. The socket keeps what it holds for Ruby until Ruby is given
    // TLA-sock> \* it. smoltcp alone would clear it ten seconds after both streams have
    // TLA-sock> \* ended, and this is that fault.
    // TLA-sock> Forgets(k) == When(Fault = "no tail" /\ k.up = "ended" /\ ~k.down /\ k.rx > 0, [k EXCEPT !.rx = 0])
    /// The socket keeps what it holds for Ruby until Ruby is given it.
    /// smoltcp clears a socket when it has been in TIME-WAIT for ten
    /// seconds, and its receive buffer with it. So those bytes are taken
    /// out of the buffer as soon as both streams have ended, and are
    /// given from the tail (`what_ruby_has_not_read_outlasts_time_wait`).
    pub fn new(s: &'a mut Socket, tail: &'a mut VecDeque<u8>) -> Self {
        if s.state() == tcp::State::TimeWait {
            while s.can_recv() {
                let _ = s.recv(|buf| {
                    tail.extend(buf.iter());
                    (buf.len(), ())
                });
            }
        }
        Sock { s, tail }
    }

    // TLA-sock> \* Sock::opening
    // TLA-sock> Opening(k) == IF k.pending THEN "pending" ELSE IF k.cut THEN "failed" ELSE "done"
    /// Says how the handshake of a socket stands. A socket that listens
    /// and has seen no SYN is pending too. smoltcp puts a socket that
    /// listened back in LISTEN when its handshake is reset, and
    /// Stack::unlisten removes such a socket before step sees it
    /// (`a_handshake_that_its_peer_resets_leaves_no_socket`).
    pub fn opening(s: &Socket) -> Opening {
        match s.state() {
            tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => Opening::Pending,
            tcp::State::Closed => Opening::Failed,
            _ => Opening::Done,
        }
    }

    /// Says what poll is to be asked for a socket: whether it has room for
    /// bytes from Ruby, and whether it holds bytes for Ruby.
    pub fn asks(s: &Socket, tail: &VecDeque<u8>) -> (bool, bool) {
        (s.can_send(), s.can_recv() || !tail.is_empty())
    }
}

impl SockCalls for Sock<'_> {
    /// Says how far the stream to the peer has come. It only goes on:
    /// from open to ending when carry ends it, and to ended when the peer
    /// acknowledges that or the connection is cut.
    fn up(&self) -> Up {
        match self.s.state() {
            tcp::State::Established | tcp::State::CloseWait => Up::Open,
            tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck => Up::Ending,
            _ => Up::Ended,
        }
    }

    /// Says whether the peer may still send. It may not once its FIN has
    /// arrived, or once the connection is cut. The FIN is taken only
    /// after every byte before it. The copy of smoltcp passes over the
    /// FIN of a segment that its window cut
    /// (`a_fin_is_not_taken_with_a_segment_that_the_window_cut`).
    fn down_open(&self) -> bool {
        matches!(self.s.state(), tcp::State::Established | tcp::State::FinWait1 | tcp::State::FinWait2)
    }

    // TLA-sock> \* Sock::has_room and Sock::fill
    // TLA-sock> HasRoom(k) == k.up = "open" /\ k.tx < TxCap
    // TLA-sock> Room(k) == TxCap - k.tx
    // TLA-sock> Filled(k, n) == [k EXCEPT !.tx = @ + n]
    /// Says whether the socket has room for bytes from Ruby now.
    fn has_room(&self) -> bool {
        self.s.can_send()
    }

    /// Lets `read` put bytes for the peer into the socket's buffer, and
    /// returns what `read` found. Returns nothing if the socket takes no
    /// bytes, which carry rules out by asking for room first.
    fn fill<R: Moved>(&mut self, read: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        let filled = |buf: &mut [u8]| {
            let found = read(buf);
            (found.bytes(), found)
        };
        self.s.send(filled).ok()
    }

    // TLA-sock> \* Sock::all_acknowledged and Sock::end
    // TLA-sock> AllAcked(k) == k.tx = 0
    // TLA-sock> End(k) == [k EXCEPT !.up = "ending"]
    /// Says whether the peer has acknowledged all that the socket took.
    fn all_acknowledged(&self) -> bool {
        self.s.send_queue() == 0
    }

    /// Ends the stream to the peer. carry does this only when the peer
    /// has acknowledged everything, because smoltcp does not send a FIN
    /// well behind data that a shut window holds back
    /// (`a_fin_does_not_ride_on_the_probe_of_a_shut_window`,
    /// `a_fin_waits_for_a_peer_that_ended_first_to_take_the_data`).
    fn end(&mut self) {
        self.s.close();
    }

    // TLA-sock> \* Sock::holds and Sock::drain
    // TLA-sock> Holds(k) == k.rx > 0
    // TLA-sock> Drained(k, n) == [k EXCEPT !.rx = @ - n]
    /// Says whether the socket holds bytes for Ruby.
    fn holds(&self) -> bool {
        !self.tail.is_empty() || self.s.can_recv()
    }

    /// Lets `write` take bytes for Ruby, the oldest first, and returns
    /// what `write` found. Returns nothing if the socket holds no bytes,
    /// which carry rules out by asking first.
    fn drain<R: Moved>(&mut self, write: impl FnOnce(&[u8]) -> R) -> Option<R> {
        if !self.tail.is_empty() {
            let found = write(self.tail.as_slices().0);
            self.tail.drain(..found.bytes());
            return Some(found);
        }
        let drained = |buf: &mut [u8]| {
            let found = write(buf);
            (found.bytes(), found)
        };
        self.s.recv(drained).ok()
    }
}
