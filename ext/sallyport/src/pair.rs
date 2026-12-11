//! What carry may ask of a connection's socket pair, and what it may take
//! for granted.
//!
//! Ruby holds one end of the pair and the stack holds the other. For each
//! way that bytes go, the kernel keeps the bytes that were written and not
//! yet read, and whether that way is shut down. It does not keep which end
//! shut it down: what Ruby writes is what we read, and one flag ends both.
//! Each method here says what carry relies on, and the tests below hold
//! Linux to it.

use crate::sock::Moved;
use crate::sys;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

// The module "pair" is this contract as the model "conn" has it. The
// lines of the module are here and beside the calls below.
//
// TLA-pair> \* This is a connection's socket pair as pair.rs lets the stack see it,
// TLA-pair> \* with what Ruby may do with its end. A state of the pair is a record
// TLA-pair> \* with these fields. The kernel keeps the first six, and our end keeps
// TLA-pair> \* the last three.
// TLA-pair> \*   fromRuby  the bytes that Ruby wrote and the stack has not read
// TLA-pair> \*   forRuby   the bytes that the stack wrote and Ruby has not read
// TLA-pair> \*   fromShut  no more goes from Ruby to the stack, because Ruby has shut
// TLA-pair> \*             down its writing or the stack its reading
// TLA-pair> \*   forShut   no more goes from the stack to Ruby
// TLA-pair> \*   gone      Ruby's end is not closed ("no"), is being closed ("going")
// TLA-pair> \*             or is closed ("yes")
// TLA-pair> \*   err       Ruby closed its end with bytes unread, and the stack has yet
// TLA-pair> \*             to be told
// TLA-pair> \*   quota     the bytes that Ruby may still write
// TLA-pair> \*   done      Pair::done
// TLA-pair> \*   deaf      Pair::deaf
// TLA-pair> \*   told      Pair::told
// TLA-pair> EXTENDS Naturals
// TLA-pair> CONSTANTS PairCap, Budget
// TLA-pair> When(cond, x) == IF cond THEN {x} ELSE {}
// TLA-pair> New == [fromRuby |-> 0, forRuby |-> 0, fromShut |-> FALSE, forShut |-> FALSE,
// TLA-pair>         gone |-> "no", err |-> FALSE, quota |-> Budget,
// TLA-pair>         done |-> FALSE, deaf |-> FALSE, told |-> FALSE]
// TLA-pair> \* Ruby may write, read, shut down either way and close, in any order and
// TLA-pair> \* at any time. Each of these is the set of the states that a move of
// TLA-pair> \* Ruby leads to, and it is empty when Ruby cannot make the move.
// TLA-pair> Writes(p) == When(p.gone = "no" /\ ~p.fromShut /\ p.fromRuby < PairCap /\ p.quota > 0,
// TLA-pair>                   [p EXCEPT !.fromRuby = @ + 1, !.quota = @ - 1])
// TLA-pair> Reads(p) == When(p.gone = "no" /\ p.forRuby > 0, [p EXCEPT !.forRuby = @ - 1])
// TLA-pair> Shuts(p) == When(p.gone = "no" /\ ~p.fromShut, [p EXCEPT !.fromShut = TRUE])
// TLA-pair>        \cup When(p.gone = "no" /\ ~p.forShut, [p EXCEPT !.forShut = TRUE])
// TLA-pair> \* Linux closes an end in two steps. It first shuts that end down, and a
// TLA-pair> \* write to the other end fails from then on. It then tells the other end:
// TLA-pair> \* poll reports the hangup, and the error if bytes were left unread.
// TLA-pair> Closes(p) == When(p.gone = "no", [p EXCEPT !.gone = "going"])
// TLA-pair>         \cup When(p.gone = "going", [p EXCEPT !.gone = "yes", !.fromShut = TRUE, !.forShut = TRUE,
// TLA-pair>                                               !.err = p.forRuby > 0, !.forRuby = 0])
// TLA-pair> Ruby(p) == Writes(p) \cup Reads(p) \cup Shuts(p) \cup Closes(p)

/// What a read of our end found.
#[derive(Debug, PartialEq)]
pub enum Took {
    /// This many bytes that Ruby wrote.
    Bytes(usize),
    /// Nothing yet, and Ruby may still write.
    Nothing,
    /// The end: no more comes from the pair.
    End,
    /// Ruby closed its end, and it had not read all that it was given.
    Reset,
}

/// What a write to our end found.
#[derive(Debug, PartialEq)]
pub enum Gave {
    /// The pair took this many bytes.
    Bytes(usize),
    /// The pair has no room until Ruby reads.
    Full,
    /// The pair takes no more, because Ruby will read no more.
    Refused,
}

impl Moved for Took {
    fn bytes(&self) -> usize {
        if let Took::Bytes(n) = self {
            *n
        } else {
            0
        }
    }
}

impl Moved for Gave {
    fn bytes(&self) -> usize {
        if let Gave::Bytes(n) = self {
            *n
        } else {
            0
        }
    }
}

/// poll reports one of these of our end, whatever events it is asked
/// about.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hangup {
    /// Bytes can still go one way or the other.
    No,
    /// No more can go either way.
    Yes,
    /// Ruby closed its end, and it had not read all that it was given.
    Unread,
}

/// carry, step and forsake make these calls on a pair, and no others.
/// Pair has them for the kernel's socket pair. A test in conn.rs has them
/// for a pair that is the record of the module "pair", and so holds those
/// functions to the model.
pub trait PairCalls {
    fn say(&self, status: u8) -> bool;
    fn read(&mut self, buf: &mut [u8]) -> Took;
    fn done(&self) -> bool;
    fn stop(&mut self);
    fn write(&mut self, buf: &[u8]) -> Gave;
    fn deaf(&self) -> bool;
    fn end(&mut self);
    fn told(&self) -> bool;
    fn hangup(&self) -> Hangup;
    fn shut(&mut self);
}

/// Our end of the pair, and what it has said so far.
pub struct Pair {
    fd: OwnedFd,
    done: bool,
    deaf: bool,
    told: bool,
}

impl PairCalls for Pair {
    // TLA-pair@60> \* Pair::say. The pair takes the status where it would take a write.
    // TLA-pair@60> Says(p) == Write(p) = "bytes"
    /// Sends the status that is the first byte of a connection that Ruby
    /// makes, and says whether the pair took it. A pair that has nothing
    /// in it takes a byte, unless Ruby has shut down its reading or the
    /// system has no memory for it.
    fn say(&self, status: u8) -> bool {
        sys::send(self.fd.as_raw_fd(), &[status]) == 1
    }

    // TLA-pair> \* Pair::read says one of these. It tells once of bytes that Ruby left
    // TLA-pair> \* unread. Took is the pair after a read that took n bytes.
    // TLA-pair> Read(p) == IF p.fromRuby > 0 THEN "bytes" ELSE IF p.err THEN "reset"
    // TLA-pair>            ELSE IF p.fromShut THEN "end" ELSE "nothing"
    // TLA-pair> Took(p, n) == [p EXCEPT !.fromRuby = @ - n, !.err = @ /\ Read(p) # "reset",
    // TLA-pair>                         !.done = @ \/ Read(p) = "end"]
    /// Reads bytes that Ruby wrote, the oldest first. A read that finds
    /// none says why. It tells once of bytes that Ruby left unread when it
    /// closed its end. After that it gives the end, if Ruby has closed its
    /// end or shut down its writing, or if we have shut down our reading
    /// (`a_read_gives_the_bytes_and_then_says_why_there_are_no_more`).
    fn read(&mut self, buf: &mut [u8]) -> Took {
        match sys::read(self.fd.as_raw_fd(), buf) {
            n if n > 0 => Took::Bytes(n as usize),
            0 => {
                self.done = true;
                Took::End
            }
            sys::AGAIN => Took::Nothing,
            _ => Took::Reset,
        }
    }

    /// Says whether no more comes from the pair: a read has given the
    /// end, or `stop` has shut down our reading.
    fn done(&self) -> bool {
        self.done
    }

    // TLA-pair> \* Pair::stop
    // TLA-pair> Stop(p) == [p EXCEPT !.fromShut = TRUE, !.done = TRUE]
    /// Ends what Ruby may write: a write by Ruby fails from now on. Ruby
    /// can still read what it is given
    /// (`a_pair_whose_reading_we_stop_refuses_what_ruby_writes`).
    fn stop(&mut self) {
        sys::shutdown(self.fd.as_raw_fd(), libc::SHUT_RD);
        self.done = true;
    }

    // TLA-pair> \* Pair::write says one of these. Room is how many bytes a write may
    // TLA-pair> \* give, and Gave is the pair after a write that gave n.
    // TLA-pair> Write(p) == IF p.forShut \/ p.gone # "no" THEN "refused"
    // TLA-pair>             ELSE IF p.forRuby < PairCap THEN "bytes" ELSE "full"
    // TLA-pair> Room(p) == IF Write(p) = "bytes" THEN PairCap - p.forRuby ELSE 0
    // TLA-pair> Gave(p, n) == [p EXCEPT !.forRuby = @ + n, !.deaf = @ \/ Write(p) = "refused"]
    /// Writes bytes for Ruby. The pair refuses them once Ruby has closed
    /// its end or shut down its reading, and from then on
    /// (`a_write_is_refused_once_ruby_reads_no_more`). While Ruby closes
    /// its end, the pair refuses them a moment before poll reports the
    /// hangup: Linux shuts down the end that closes before it tells the
    /// other. No test can hold that moment.
    fn write(&mut self, buf: &[u8]) -> Gave {
        match sys::send(self.fd.as_raw_fd(), buf) {
            n if n > 0 => Gave::Bytes(n as usize),
            0 | sys::AGAIN => Gave::Full,
            _ => {
                self.deaf = true;
                Gave::Refused
            }
        }
    }

    /// Says whether the pair has refused a write.
    fn deaf(&self) -> bool {
        self.deaf
    }

    // TLA-pair> \* Pair::end
    // TLA-pair> End(p) == [p EXCEPT !.forShut = TRUE, !.told = TRUE]
    /// Ends what Ruby reads, after the bytes that were written already
    /// (`ruby_reads_the_end_after_what_it_was_given`).
    fn end(&mut self) {
        sys::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR);
        self.told = true;
    }

    /// Says whether `end` has ended what Ruby reads.
    fn told(&self) -> bool {
        self.told
    }

    // TLA-pair> \* Pair::hangup. poll reports a hangup when no more can go either way,
    // TLA-pair> \* and it tells of bytes that Ruby left unread until a read has.
    // TLA-pair> HungUp(p) == p.fromShut /\ p.forShut
    // TLA-pair> Unread(p) == p.err
    /// Says what poll reports of our end. It reports a hangup when no
    /// more can go either way: Ruby has closed its end, or each way is
    /// shut down, by either end. It reports no hangup for a Ruby that has
    /// only shut down its reading or only its writing
    /// (`poll_reports_a_hangup_when_no_more_can_go_either_way`). It tells
    /// of bytes that Ruby left unread when it closed, until a read has
    /// told of them (`a_read_gives_the_bytes_and_then_says_why_there_are_no_more`).
    fn hangup(&self) -> Hangup {
        match sys::revents(self.fd.as_raw_fd(), 0) {
            r if r & libc::POLLERR != 0 => Hangup::Unread,
            r if r & libc::POLLHUP != 0 => Hangup::Yes,
            _ => Hangup::No,
        }
    }

    // TLA-pair> \* Pair::shut
    // TLA-pair> Shut(p) == [p EXCEPT !.fromShut = TRUE, !.forShut = TRUE]
    /// Shuts our end down both ways. To our end, the pair is then what a
    /// pair is whose other end Ruby has closed: a read gives what Ruby had
    /// written and then the end, a write is refused, and poll reports a
    /// hangup. Ruby reads what it was given and then the end, and a write
    /// by Ruby fails (`a_pair_that_we_shut_down_is_as_one_that_ruby_closed`).
    fn shut(&mut self) {
        sys::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR);
    }
}

impl Pair {
    pub fn new(fd: OwnedFd) -> Pair {
        Pair { fd, done: false, deaf: false, told: false }
    }

    // TLA-pair> \* poll reports that there is something to read when a read would not say
    // TLA-pair> \* "nothing". It reports room for a write later than a write would find
    // TLA-pair> \* it, and it does not report a pair that would refuse a write.
    // TLA-pair> Readable(p) == p.fromRuby > 0 \/ p.fromShut
    // TLA-pair> Writable(p) == 4 * p.forRuby <= PairCap
    /// Returns our end as poll takes it. poll reports that there is
    /// something to read when a read would give bytes or the end. It
    /// reports room for a write later than a write would find it: only
    /// when Ruby has no more than about a quarter of the pair left to
    /// read. And it does not report that the pair would refuse a write
    /// (`poll_reports_room_later_than_a_write_finds_it`).
    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Returns how many bytes that Ruby wrote wait to be read.
    pub fn waiting(&self) -> usize {
        sys::readable(self.fd.as_raw_fd())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlc::fields;
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::io::{ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    // The module "pair" has no configuration: the model "conn" is checked
    // with it. The model "pairs" lets Ruby and the stack make every move
    // and call that "pair" has, in any order, so that TLC reaches each
    // state that the module allows. `rake conform` has TLC write each step
    // in each of those states, and the last test below makes each step on
    // a pair of the kernel.
    //
    // TLA-pairs> EXTENDS Naturals
    // TLA-pairs> CONSTANTS PairCap, Budget
    // TLA-pairs> P == INSTANCE pair
    // TLA-pairs> VARIABLE p
    // TLA-pairs> \* Linux closes Ruby's end in one call, and a test cannot stop it between
    // TLA-pairs> \* the two steps that "pair" has of a close. So a close is one step here.
    // TLA-pairs> Closed(q) == UNION {P!Closes(r) : r \in {r \in P!Closes(q) : r.gone = "going"}}
    // TLA-pairs> \* A step is who makes it, how many bytes it moves, what the call said, and
    // TLA-pairs> \* the pair after it. step sends Ruby the status before any bytes, so a
    // TLA-pairs> \* pair is told the status only while it holds nothing for Ruby.
    // TLA-pairs> Step(name, n, said, q) == [step |-> name, n |-> n, said |-> said, to |-> q]
    // TLA-pairs> Moves(q) ==
    // TLA-pairs>        {Step("ruby writes", 1, "", r) : r \in P!Writes(q)}
    // TLA-pairs>   \cup {Step("ruby reads", 1, "", r) : r \in P!Reads(q)}
    // TLA-pairs>   \cup {Step(IF r.fromShut # q.fromShut THEN "ruby shuts its writing" ELSE "ruby shuts its reading",
    // TLA-pairs>              0, "", r) : r \in P!Shuts(q)}
    // TLA-pairs>   \cup {Step("ruby closes", 0, "", r) : r \in Closed(q)}
    // TLA-pairs>   \cup {Step("read", n, P!Read(q), P!Took(q, n)) : n \in IF P!Read(q) = "bytes" THEN 1..q.fromRuby ELSE {0}}
    // TLA-pairs>   \cup {Step("write", n, P!Write(q), P!Gave(q, n)) : n \in IF P!Write(q) = "bytes" THEN 1..P!Room(q) ELSE {0}}
    // TLA-pairs>   \cup {Step("stop", 0, "", P!Stop(q)), Step("end", 0, "", P!End(q)), Step("shut", 0, "", P!Shut(q))}
    // TLA-pairs>   \cup P!When(q.forRuby = 0, Step("say", 0, IF P!Says(q) THEN "took" ELSE "refused", q))
    // TLA-pairs> Init == p = P!New
    // TLA-pairs> Next == \E m \in Moves(p) : p' = m.to
    // TLA-pairs> Spec == Init /\ [][Next]_p
    // TLA-pairs> \* What the test can see of a pair. Ruby's budget is the test's to keep,
    // TLA-pairs> \* and the kernel does not keep it.
    // TLA-pairs> Seen(q) == [fromRuby |-> q.fromRuby, forRuby |-> q.forRuby, fromShut |-> q.fromShut,
    // TLA-pairs>             forShut |-> q.forShut, gone |-> q.gone, err |-> q.err,
    // TLA-pairs>             done |-> q.done, deaf |-> q.deaf, told |-> q.told,
    // TLA-pairs>             readable |-> P!Readable(q), writable |-> P!Writable(q),
    // TLA-pairs>             hungup |-> P!HungUp(q), unread |-> P!Unread(q),
    // TLA-pairs>             writes |-> P!Writes([q EXCEPT !.quota = 1]) # {}, reads |-> P!Reads(q) # {}]
    // TLA-pairs> \* tools/tla writes the elements of Steps for the test below. A step from a
    // TLA-pairs> \* new pair says so, and the test finds its way to each state from there.
    // TLA-pairs> Steps == {[cap |-> PairCap, new |-> Seen(p) = Seen(P!New), from |-> Seen(p), step |-> m.step,
    // TLA-pairs>            n |-> m.n, said |-> m.said, to |-> Seen(m.to)] : m \in Moves(p)}
    //
    // TLA-pairs.cfg> SPECIFICATION Spec
    // TLA-pairs.cfg> CONSTANTS PairCap = 2
    // TLA-pairs.cfg>   Budget = 2
    // TLA-pairs.cfg/one> PairCap = 1

    /// Makes a pair, and returns our end and Ruby's end.
    fn pair() -> (Pair, UnixStream) {
        let (ours, theirs) = sys::socketpair(libc::SOCK_STREAM).unwrap();
        let ruby = UnixStream::from(theirs);
        ruby.set_nonblocking(true).unwrap();
        (Pair::new(ours), ruby)
    }

    /// Says whether poll reports that our end has room for a write.
    fn room(ours: &Pair) -> bool {
        sys::revents(ours.raw(), libc::POLLOUT) & libc::POLLOUT != 0
    }

    /// Says whether poll reports that our end has something to read.
    fn readable(ours: &Pair) -> bool {
        sys::revents(ours.raw(), libc::POLLIN) & libc::POLLIN != 0
    }

    /// Writes to our end until the pair is full, and returns how many
    /// bytes it took.
    fn fill(ours: &mut Pair) -> usize {
        let mut took = 0;
        while let Gave::Bytes(n) = ours.write(&[7; 1024]) {
            took += n;
        }
        took
    }

    #[test]
    fn a_read_gives_the_bytes_and_then_says_why_there_are_no_more() {
        let buf = &mut [0; 16];
        let (mut ours, mut ruby) = pair();
        assert!(ours.read(buf) == Took::Nothing && !readable(&ours));
        ruby.write_all(b"abc").unwrap();
        assert!(readable(&ours) && ours.read(buf) == Took::Bytes(3) && ours.read(buf) == Took::Nothing);
        ruby.write_all(b"de").unwrap();
        ruby.shutdown(Shutdown::Write).unwrap();
        assert!(ours.read(buf) == Took::Bytes(2) && !ours.done());
        assert!(readable(&ours) && ours.read(buf) == Took::End && ours.done());

        // Ruby closes with bytes unread, after it wrote some.
        let (mut ours, mut ruby) = pair();
        ruby.write_all(b"abc").unwrap();
        assert_eq!(ours.write(b"xyz"), Gave::Bytes(3));
        drop(ruby);
        assert_eq!(ours.hangup(), Hangup::Unread);
        assert!(ours.read(buf) == Took::Bytes(3) && ours.hangup() == Hangup::Unread);
        assert!(ours.read(buf) == Took::Reset && ours.hangup() == Hangup::Yes && !ours.done());
        assert!(ours.read(buf) == Took::End && ours.done());

        // Ruby closes with nothing unread.
        let (mut ours, mut ruby) = pair();
        ruby.write_all(b"abc").unwrap();
        drop(ruby);
        assert!(ours.hangup() == Hangup::Yes && ours.read(buf) == Took::Bytes(3) && ours.read(buf) == Took::End);
    }

    #[test]
    fn a_write_is_refused_once_ruby_reads_no_more() {
        let (mut ours, ruby) = pair();
        assert!(ours.write(b"abc") == Gave::Bytes(3) && !ours.deaf());
        ruby.shutdown(Shutdown::Read).unwrap();
        assert!(ours.write(b"abc") == Gave::Refused && ours.deaf());
        assert_eq!(ours.hangup(), Hangup::No, "Ruby may still write");

        let (mut ours, ruby) = pair();
        drop(ruby);
        assert!(ours.write(b"abc") == Gave::Refused && ours.hangup() == Hangup::Yes);
    }

    #[test]
    fn poll_reports_room_later_than_a_write_finds_it() {
        let (mut ours, mut ruby) = pair();
        assert!(room(&ours));
        let all = fill(&mut ours);
        assert!(all > 4096 && !room(&ours));
        let mut read = ruby.read(&mut [0; 2048]).unwrap();
        assert!(matches!(ours.write(&[7]), Gave::Bytes(1)) && !room(&ours));
        // poll reports room when about a quarter is left to read.
        let buf = &mut [0; 1024];
        while !room(&ours) {
            read += ruby.read(buf).unwrap();
        }
        assert!(read > all / 2 && read < all, "{read} of {all}");

        // It does not report a pair that would refuse the write.
        let (mut ours, ruby) = pair();
        fill(&mut ours);
        ruby.shutdown(Shutdown::Read).unwrap();
        assert!(!room(&ours) && ours.write(&[7]) == Gave::Refused && !room(&ours));
    }

    #[test]
    fn poll_reports_a_hangup_when_no_more_can_go_either_way() {
        // Each end shuts down its writing.
        let (mut ours, ruby) = pair();
        ruby.shutdown(Shutdown::Write).unwrap();
        assert_eq!(ours.hangup(), Hangup::No);
        ours.end();
        assert!(ours.hangup() == Hangup::Yes && ours.told());

        // Ruby shuts its end down both ways, and does not close it.
        let (ours, ruby) = pair();
        ruby.shutdown(Shutdown::Read).unwrap();
        assert_eq!(ours.hangup(), Hangup::No);
        ruby.shutdown(Shutdown::Write).unwrap();
        assert_eq!(ours.hangup(), Hangup::Yes);

        // We stop what Ruby writes, and Ruby stops reading.
        let (mut ours, ruby) = pair();
        ours.stop();
        assert_eq!(ours.hangup(), Hangup::No);
        ruby.shutdown(Shutdown::Read).unwrap();
        assert_eq!(ours.hangup(), Hangup::Yes);
    }

    #[test]
    fn a_pair_whose_reading_we_stop_refuses_what_ruby_writes() {
        let (mut ours, mut ruby) = pair();
        ruby.write_all(b"before").unwrap();
        ours.stop();
        assert!(ours.done());
        assert_eq!(ruby.write(b"after").unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        let buf = &mut [0; 16];
        assert_eq!(ruby.read(buf).unwrap(), 3);
        assert_eq!(ruby.read(buf).unwrap_err().kind(), ErrorKind::WouldBlock, "what Ruby reads has not ended");
    }

    #[test]
    fn ruby_reads_the_end_after_what_it_was_given() {
        let (mut ours, mut ruby) = pair();
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        ours.end();
        assert_eq!(ours.write(b"abc"), Gave::Refused);
        let buf = &mut [0; 16];
        assert!(ruby.read(buf).unwrap() == 3 && ruby.read(buf).unwrap() == 0);
        ruby.write_all(b"still").unwrap();
        assert_eq!(ours.read(buf), Took::Bytes(5));
    }

    #[test]
    fn a_pair_that_we_shut_down_is_as_one_that_ruby_closed() {
        let (mut ours, mut ruby) = pair();
        ruby.write_all(b"before").unwrap();
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        ours.shut();
        assert_eq!(ours.hangup(), Hangup::Yes);
        assert_eq!(ruby.write(b"after").unwrap_err().kind(), ErrorKind::BrokenPipe);
        let buf = &mut [0; 16];
        assert!(ours.read(buf) == Took::Bytes(6) && ours.read(buf) == Took::End);
        assert_eq!(ours.write(b"abc"), Gave::Refused);
        assert!(ruby.read(buf).unwrap() == 3 && ruby.read(buf).unwrap() == 0);
    }

    /// The size of each write and read of the test that moves bytes. The
    /// kernel keeps each write in a buffer of its own, so a pair holds a
    /// number of them that does not depend on the order of the writes.
    const CHUNK: usize = 1024;

    /// A pair of the kernel that the test drives as the model "pairs"
    /// says, with Ruby's end, or none once Ruby has closed it. A count of
    /// the model is a number of chunks: the pair is full at the cap, and
    /// each count below it is that many parts of the pair.
    struct Kernel {
        ours: Pair,
        ruby: Option<UnixStream>,
        cap: usize,
        full: usize,
    }

    impl Kernel {
        fn new(cap: usize, full: usize) -> Kernel {
            let (ours, ruby) = pair();
            Kernel { ours, ruby: Some(ruby), cap, full }
        }

        /// Returns how many chunks a count of the model is.
        fn chunks(&self, count: usize) -> usize {
            if count == self.cap {
                self.full
            } else {
                count * (self.full / self.cap)
            }
        }

        /// Returns the count of the model that a number of bytes is.
        fn count(&self, bytes: usize) -> Result<usize, String> {
            (0..=self.cap)
                .find(|&count| self.chunks(count) * CHUNK == bytes)
                .ok_or_else(|| format!("{bytes} bytes are no count of the model"))
        }

        /// Returns how many chunks that Ruby wrote wait for our end.
        fn written(&self) -> usize {
            sys::readable(self.ours.raw()) / CHUNK
        }

        /// Returns how many chunks that our end wrote wait for Ruby.
        fn unread(&self) -> usize {
            self.ruby.as_ref().map_or(0, |ruby| sys::readable(ruby.as_raw_fd()) / CHUNK)
        }

        fn ruby(&mut self) -> &mut UnixStream {
            self.ruby.as_mut().expect("Ruby's end is open")
        }

        /// Makes the step of a line of Steps, and says what came of it
        /// that the line does not say.
        fn step(&mut self, f: &HashMap<String, String>) -> Result<(), String> {
            let count = |name: &str| f[name].parse::<usize>().unwrap();
            let said = f["said"].as_str();
            match f["step"].as_str() {
                "ruby writes" => {
                    for _ in self.written()..self.chunks(count("from.fromRuby") + 1) {
                        let wrote = self.ruby().write(&[1; CHUNK]).map_err(|e| format!("Ruby could not write: {e}"))?;
                        (wrote == CHUNK).then_some(()).ok_or(format!("Ruby wrote {wrote} bytes"))?;
                    }
                }
                "ruby reads" => {
                    let want = (self.unread() - self.chunks(count("from.forRuby") - 1)) * CHUNK;
                    let read = self.ruby().read(&mut vec![0; want]).map_err(|e| format!("Ruby could not read: {e}"))?;
                    (read == want).then_some(()).ok_or(format!("Ruby read {read} of {want} bytes"))?;
                }
                "ruby shuts its writing" => self.ruby().shutdown(Shutdown::Write).map_err(|e| e.to_string())?,
                "ruby shuts its reading" => self.ruby().shutdown(Shutdown::Read).map_err(|e| e.to_string())?,
                "ruby closes" => self.ruby = None,
                "read" => {
                    let (took, want) = if said == "bytes" {
                        let want = (self.written() - self.chunks(count("from.fromRuby") - count("n"))) * CHUNK;
                        (self.ours.read(&mut vec![0; want]), Took::Bytes(want))
                    } else {
                        let want = match said {
                            "nothing" => Took::Nothing,
                            "end" => Took::End,
                            _ => Took::Reset,
                        };
                        (self.ours.read(&mut [0; CHUNK]), want)
                    };
                    (took == want).then_some(()).ok_or(format!("a read gave {took:?}"))?;
                }
                "write" => {
                    let gave = self.ours.write(&[7; CHUNK]);
                    let want = match said {
                        "bytes" => Gave::Bytes(CHUNK),
                        "full" => Gave::Full,
                        _ => Gave::Refused,
                    };
                    (gave == want).then_some(()).ok_or(format!("a write gave {gave:?}"))?;
                    if said == "bytes" {
                        for _ in self.unread()..self.chunks(count("from.forRuby") + count("n")) {
                            let gave = self.ours.write(&[7; CHUNK]);
                            (gave == want).then_some(()).ok_or(format!("a later write gave {gave:?}"))?;
                        }
                    }
                }
                "say" => {
                    let took = self.ours.say(5);
                    (took == (said == "took")).then_some(()).ok_or(format!("say gave {took}"))?;
                    // The module has no byte for the status. Ruby reads it
                    // at once, and the pair is then as the module has it.
                    if took {
                        let mut status = [0; 2];
                        let read = self.ruby().read(&mut status).map_err(|e| format!("Ruby could not read: {e}"))?;
                        (read == 1 && status[0] == 5)
                            .then_some(())
                            .ok_or(format!("Ruby read {:?}", &status[..read]))?;
                    }
                }
                "stop" => self.ours.stop(),
                "end" => self.ours.end(),
                "shut" => self.ours.shut(),
                step => panic!("the model has no step {step}"),
            }
            Ok(())
        }

        /// Says whether the pair is what the half of a line of Steps
        /// under `side` says that it is.
        fn is(&mut self, f: &HashMap<String, String>, side: &str) -> Result<(), String> {
            let ours = self.ours.raw();
            let events = sys::revents(ours, libc::POLLIN | libc::POLLOUT | libc::POLLRDHUP);
            let has = |event| (events & event != 0).to_string().to_uppercase();
            let hangup = match self.ours.hangup() {
                Hangup::No => ("FALSE", "FALSE"),
                Hangup::Yes => ("TRUE", "FALSE"),
                Hangup::Unread => ("TRUE", "TRUE"),
            };
            let for_shut = self
                .ruby
                .as_ref()
                .is_none_or(|ruby| sys::revents(ruby.as_raw_fd(), libc::POLLRDHUP) & libc::POLLRDHUP != 0);
            let flag = |b: bool| b.to_string().to_uppercase();
            let seen = [
                ("fromRuby", self.count(sys::readable(ours))?.to_string()),
                ("forRuby", self.count(self.unread() * CHUNK)?.to_string()),
                ("fromShut", has(libc::POLLRDHUP)),
                ("forShut", flag(for_shut)),
                ("gone", if self.ruby.is_some() { "no" } else { "yes" }.to_string()),
                ("err", has(libc::POLLERR)),
                ("done", flag(self.ours.done())),
                ("deaf", flag(self.ours.deaf())),
                ("told", flag(self.ours.told())),
                ("readable", has(libc::POLLIN)),
                ("writable", has(libc::POLLOUT)),
                ("hungup", hangup.0.to_string()),
                ("unread", hangup.1.to_string()),
            ];
            for (name, value) in seen {
                let want = &f[&format!("{side}.{name}")];
                if *want != value {
                    return Err(format!("{name} is {value}, and the model has {want}"));
                }
            }
            // Where the model has no write by Ruby, the kernel refuses a
            // write by Ruby. Where it has no read by Ruby, a read by Ruby
            // gives no bytes.
            if let Some(ruby) = self.ruby.as_mut() {
                if f[&format!("{side}.writes")] == "FALSE" {
                    if let Ok(n) = ruby.write(&[1; CHUNK]) {
                        return Err(format!("Ruby wrote {n} bytes where the model has no write"));
                    }
                }
                if f[&format!("{side}.reads")] == "FALSE" {
                    if let Ok(n @ 1..) = ruby.read(&mut [0; CHUNK]) {
                        return Err(format!("Ruby read {n} bytes where the model has no read"));
                    }
                }
            }
            Ok(())
        }
    }

    /// Returns the half of a line of Steps that is under `side`, as one
    /// text that names a state of the model.
    fn state(f: &HashMap<String, String>, side: &str) -> String {
        let mut fields: Vec<String> = f
            .iter()
            .filter_map(|(name, value)| Some(format!("{}={value}", name.strip_prefix(&format!("{side}."))?)))
            .collect();
        fields.sort();
        fields.join(" ")
    }

    #[test]
    fn the_kernel_does_what_the_module_pair_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_PAIR_STEPS") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() > 1000, "TLC reaches more steps than {path:?} has");
        // A pair holds as many chunks one way as the other.
        let full = {
            let (mut ours, mut ruby) = pair();
            let ours_full =
                std::iter::from_fn(|| (ours.write(&[7; CHUNK]) == Gave::Bytes(CHUNK)).then_some(())).count();
            let ruby_full = std::iter::from_fn(|| ruby.write(&[1; CHUNK]).ok().filter(|&n| n == CHUNK)).count();
            assert_eq!(ours_full, ruby_full);
            ours_full
        };
        let mut steps = 0;
        let caps: BTreeSet<usize> = lines.iter().map(|line| fields(line)["cap"].parse().unwrap()).collect();
        for cap in caps {
            let edges: Vec<HashMap<String, String>> =
                lines.iter().map(|line| fields(line)).filter(|f| f["cap"] == cap.to_string()).collect();
            let new = edges.iter().find(|f| f["new"] == "TRUE").map(|f| state(f, "from")).expect("a new pair");
            // For each state, this keeps the first step that reaches it and
            // the state before that step. They give the shortest way to the
            // state from a new pair.
            let mut before: HashMap<String, (String, usize)> = HashMap::new();
            let mut queue = VecDeque::from([new.clone()]);
            let mut out: HashMap<String, Vec<usize>> = HashMap::new();
            for (at, f) in edges.iter().enumerate() {
                out.entry(state(f, "from")).or_default().push(at);
            }
            while let Some(s) = queue.pop_front() {
                for &at in out.get(&s).into_iter().flatten() {
                    let to = state(&edges[at], "to");
                    if to != new && !before.contains_key(&to) {
                        before.insert(to.clone(), (s.clone(), at));
                        queue.push_back(to);
                    }
                }
            }
            for (at, f) in edges.iter().enumerate() {
                let mut way = vec![at];
                let mut s = state(f, "from");
                while s != new {
                    let (prior, step) = before.get(&s).unwrap_or_else(|| panic!("no way to {s}")).clone();
                    way.push(step);
                    s = prior;
                }
                let mut kernel = Kernel::new(cap, full);
                kernel.is(&edges[way[way.len() - 1]], "from").unwrap_or_else(|e| panic!("a new pair: {e}"));
                for &at in way.iter().rev() {
                    let f = &edges[at];
                    let line = format!("{} {} {} from {}", f["step"], f["n"], f["said"], state(f, "from"));
                    kernel.step(f).unwrap_or_else(|e| panic!("{e} in {line}"));
                    kernel.is(f, "to").unwrap_or_else(|e| panic!("{e} after {line}"));
                    steps += 1;
                }
            }
        }
        // `rake conform` stops unless a test prints that it held the kernel
        // to the file.
        println!(
            "{} lines in {full} chunks of {CHUNK} bytes, {steps} steps, held to {}",
            lines.len(),
            std::path::Path::new(&path).display()
        );
    }
}
