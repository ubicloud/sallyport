//! A pair in memory, for a caller inside this library: the SSH client.
//!
//! A socket pair costs two descriptors a connection, and a system call
//! and a copy each way for each read and write. A caller that lives in
//! this process needs neither. So a connection may have a pair in memory:
//! two queues of bytes under a lock, with the same flags that the kernel
//! keeps for a socket pair. Our end of it makes the calls of PairCalls
//! with the meanings that pair.rs gives them, so carry and the model
//! "pair" hold of it as they do of a socket pair. The caller's end is a
//! stream that a task polls.
//!
//! The kernel tells the tunnel's thread of a socket pair through epoll.
//! Here the caller's end tells the thread itself: each move that could
//! move the connection on (bytes written, bytes read, a shutdown, the
//! end) queues the pair on the thread's `kicked` list and wakes the
//! thread, which gives the connection cause for a pass. A pair is queued
//! once until the thread takes it, so a burst of moves costs one wake.
//! The thread may find nothing to do, which costs a pass and no more: a
//! wake that is too many is harmless, and a wake that is missing would
//! leave the connection at rest.

use crate::engine::Shared;
use crate::pair::{Gave, Hangup, Took};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

/// How many bytes each way may hold, as a socket pair's buffer would.
pub const CAP: usize = 256 << 10;

/// What the two ends share.
pub struct Core {
    state: Mutex<State>,
    /// The pair is on the thread's `kicked` list.
    queued: AtomicBool,
    /// The connection's id in the stack, or 0 until it has one.
    id: AtomicU64,
    shared: Arc<Shared>,
}

/// The flags have the names of the model "pair", where Ruby is the caller.
#[derive(Default)]
struct State {
    /// What the caller wrote and the stack has not read.
    from_caller: VecDeque<u8>,
    /// What the stack wrote and the caller has not read.
    for_caller: VecDeque<u8>,
    /// No more goes from the caller to the stack.
    from_shut: bool,
    /// No more goes from the stack to the caller.
    for_shut: bool,
    /// The caller has dropped its end.
    gone: bool,
    /// The caller dropped its end with bytes unread, and the stack has
    /// yet to be told.
    err: bool,
    /// The stack found no room for all that it had to write, and waits
    /// to be told of room: poll would report it on a socket pair.
    wants_room: bool,
    /// The task that waits to read, and the one that waits to write.
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    fn wake_reader(&mut self) {
        if let Some(w) = self.reader.take() {
            w.wake();
        }
    }

    fn wake_writer(&mut self) {
        if let Some(w) = self.writer.take() {
            w.wake();
        }
    }
}

/// Takes up to `buf.len()` bytes from the front of `q`.
fn take(q: &mut VecDeque<u8>, buf: &mut [u8]) -> usize {
    let n = buf.len().min(q.len());
    let (a, b) = q.as_slices();
    let from_a = n.min(a.len());
    buf[..from_a].copy_from_slice(&a[..from_a]);
    buf[from_a..n].copy_from_slice(&b[..n - from_a]);
    q.drain(..n);
    // A quiet connection gives back what a burst took.
    if q.is_empty() && q.capacity() > 16 << 10 {
        *q = VecDeque::new();
    }
    n
}

impl Core {
    pub fn new(shared: Arc<Shared>) -> Arc<Core> {
        Arc::new(Core { state: Mutex::default(), queued: AtomicBool::new(false), id: AtomicU64::new(0), shared })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Gives the pair its connection's id. A kick before this gives no
    /// connection cause, and needs to give none: a connection has cause
    /// for its first pass.
    pub fn bind(&self, id: u64) {
        self.id.store(id, Ordering::Release);
    }

    /// Takes the pair off the `kicked` list, and returns its connection's
    /// id. The thread calls this before the pass, so a move after it
    /// queues the pair again.
    pub fn unqueue(&self) -> u64 {
        self.queued.store(false, Ordering::Release);
        self.id.load(Ordering::Acquire)
    }

    /// Tells the thread that the caller moved.
    fn kick(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.shared.kicked.lock().unwrap_or_else(|e| e.into_inner()).push(self.clone());
            self.shared.wake();
        }
    }

    // Our end. These are the calls of PairCalls and Pair, as pair.rs
    // describes them, for a pair in memory.

    pub fn read(&self, buf: &mut [u8]) -> Took {
        let mut s = self.lock();
        if !s.from_caller.is_empty() {
            let n = take(&mut s.from_caller, buf);
            s.wake_writer();
            Took::Bytes(n)
        } else if s.err {
            s.err = false;
            Took::Reset
        } else if s.from_shut {
            Took::End
        } else {
            Took::Nothing
        }
    }

    pub fn stop(&self) {
        let mut s = self.lock();
        s.from_shut = true;
        s.wake_writer();
    }

    pub fn write(&self, buf: &[u8]) -> Gave {
        let mut s = self.lock();
        if s.for_shut || s.gone {
            return Gave::Refused;
        }
        let n = buf.len().min(CAP - s.for_caller.len());
        s.wants_room |= n < buf.len();
        if n == 0 {
            return Gave::Full;
        }
        s.for_caller.extend(&buf[..n]);
        s.wake_reader();
        Gave::Bytes(n)
    }

    pub fn end(&self) {
        let mut s = self.lock();
        s.for_shut = true;
        s.wake_reader();
    }

    pub fn hangup(&self) -> Hangup {
        let s = self.lock();
        if s.err {
            Hangup::Unread
        } else if s.from_shut && s.for_shut {
            Hangup::Yes
        } else {
            Hangup::No
        }
    }

    pub fn shut(&self) {
        let mut s = self.lock();
        s.from_shut = true;
        s.for_shut = true;
        s.wake_reader();
        s.wake_writer();
    }

    pub fn say(&self, status: u8) -> bool {
        let mut s = self.lock();
        if s.for_shut || s.gone {
            return false;
        }
        s.for_caller.push_back(status);
        s.wake_reader();
        true
    }

    pub fn waiting(&self) -> usize {
        self.lock().from_caller.len()
    }

    /// Our end is dropped: the stack has done with the connection, or
    /// the thread has ended. To the caller that is a socket pair whose
    /// other end was closed: it reads what it was given and then the end,
    /// and its writes fail.
    pub fn drop_ours(&self) {
        self.shut();
    }
}

/// The caller's end of a pair in memory. Dropping it is closing it.
pub struct Stream {
    core: Arc<Core>,
}

impl Stream {
    pub fn new(core: Arc<Core>) -> Stream {
        Stream { core }
    }

    /// Reads what the stack has written, or the end (0).
    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut s = self.core.lock();
        if !s.for_caller.is_empty() {
            let n = take(&mut s.for_caller, buf);
            // The stack is told of room as poll tells of it on a socket
            // pair: once a quarter or less is left to read.
            let room = s.wants_room && 4 * s.for_caller.len() <= CAP;
            s.wants_room &= !room;
            drop(s);
            if room {
                self.core.kick();
            }
            Poll::Ready(Ok(n))
        } else if s.for_shut {
            Poll::Ready(Ok(0))
        } else {
            s.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    /// Writes for the stack, as much as there is room for.
    pub fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.core.lock();
        if s.from_shut {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = buf.len().min(CAP - s.from_caller.len());
        if n == 0 {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        s.from_caller.extend(&buf[..n]);
        drop(s);
        self.core.kick();
        Poll::Ready(Ok(n))
    }

    /// Shuts down the caller's writing: the stack reads the end after
    /// what was written.
    pub fn shutdown(&self) {
        self.core.lock().from_shut = true;
        self.core.kick();
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut s = self.core.lock();
        s.gone = true;
        s.from_shut = true;
        s.for_shut = true;
        s.err = !s.for_caller.is_empty();
        s.for_caller = VecDeque::new();
        drop(s);
        self.core.kick();
    }
}

#[cfg(test)]
mod tests {
    //! The tests of pair.rs, for a pair in memory: our end is a Pair, as
    //! the stack has it, and the caller's end is a Stream.
    use super::*;
    use crate::engine::Shared;
    use crate::pair::{Pair, PairCalls};
    use crate::sys;
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use std::task::Waker;

    fn shared() -> Arc<Shared> {
        Arc::new(Shared {
            cmds: Mutex::default(),
            dead: AtomicBool::new(false),
            eventfd: sys::eventfd().unwrap(),
            stop: AtomicBool::new(false),
            kicked: Mutex::default(),
            linger: AtomicU32::new(0),
        })
    }

    /// Makes a pair, and returns the shared state, our end and the caller's.
    fn pair() -> (Arc<Shared>, Pair, Stream) {
        let shared = shared();
        let core = Core::new(shared.clone());
        core.bind(9);
        (shared, Pair::mem(core.clone()), Stream::new(core))
    }

    /// Takes the kicked list, as the thread does, and returns the ids.
    fn kicked(shared: &Shared) -> Vec<u64> {
        let list = std::mem::take(&mut *shared.kicked.lock().unwrap());
        list.iter().map(|c| c.unqueue()).collect()
    }

    fn read(s: &Stream, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        s.poll_read(&mut Context::from_waker(Waker::noop()), buf)
    }

    fn write(s: &Stream, buf: &[u8]) -> Poll<io::Result<usize>> {
        s.poll_write(&mut Context::from_waker(Waker::noop()), buf)
    }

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
        let (_s, mut ours, caller) = pair();
        assert_eq!(ours.read(buf), Took::Nothing);
        assert!(matches!(write(&caller, b"abc"), Poll::Ready(Ok(3))));
        assert!(ours.read(buf) == Took::Bytes(3) && ours.read(buf) == Took::Nothing);
        assert!(matches!(write(&caller, b"de"), Poll::Ready(Ok(2))));
        caller.shutdown();
        assert!(ours.read(buf) == Took::Bytes(2) && !ours.done());
        assert!(ours.read(buf) == Took::End && ours.done());

        // The caller drops its end with bytes unread, after it wrote some.
        let (_s, mut ours, caller) = pair();
        assert!(matches!(write(&caller, b"abc"), Poll::Ready(Ok(3))));
        assert_eq!(ours.write(b"xyz"), Gave::Bytes(3));
        drop(caller);
        assert_eq!(ours.hangup(), Hangup::Unread);
        assert!(ours.read(buf) == Took::Bytes(3) && ours.hangup() == Hangup::Unread);
        assert!(ours.read(buf) == Took::Reset && ours.hangup() == Hangup::Yes && !ours.done());
        assert!(ours.read(buf) == Took::End && ours.done());

        // It drops its end with nothing unread.
        let (_s, mut ours, caller) = pair();
        assert!(matches!(write(&caller, b"abc"), Poll::Ready(Ok(3))));
        drop(caller);
        assert!(ours.hangup() == Hangup::Yes && ours.read(buf) == Took::Bytes(3) && ours.read(buf) == Took::End);
    }

    #[test]
    fn a_write_is_refused_once_the_caller_is_gone() {
        let (_s, mut ours, caller) = pair();
        assert!(ours.write(b"abc") == Gave::Bytes(3) && !ours.deaf());
        drop(caller);
        assert!(ours.write(b"abc") == Gave::Refused && ours.deaf());
        assert_eq!(ours.hangup(), Hangup::Unread, "it dropped 3 bytes unread");
    }

    #[test]
    fn the_caller_kicks_when_room_comes_back_and_not_for_each_read() {
        let (shared, mut ours, caller) = pair();
        let all = fill(&mut ours);
        assert!(all == CAP && ours.write(&[7]) == Gave::Full);
        let buf = &mut [0; 1024];
        let mut read = 0;
        while kicked(&shared).is_empty() {
            match read_some(&caller, buf) {
                0 => panic!("no kick after {read}"),
                n => read += n,
            }
        }
        // As poll tells of room: once about a quarter is left to read.
        assert!(read >= all * 3 / 4 && read < all, "{read} of {all}");
        // No more kicks until the stack finds no room again.
        read_some(&caller, buf);
        assert!(kicked(&shared).is_empty());
    }

    fn read_some(s: &Stream, buf: &mut [u8]) -> usize {
        match read(s, buf) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_burst_of_moves_queues_the_pair_once() {
        let (shared, _ours, caller) = pair();
        for _ in 0..5 {
            assert!(matches!(write(&caller, b"x"), Poll::Ready(Ok(1))));
        }
        assert_eq!(kicked(&shared), [9]);
        assert!(matches!(write(&caller, b"x"), Poll::Ready(Ok(1))));
        caller.shutdown();
        drop(caller);
        assert_eq!(kicked(&shared), [9], "queued again once it was taken");
    }

    #[test]
    fn a_full_pair_has_the_caller_wait_and_then_write() {
        let (_s, mut ours, caller) = pair();
        while let Poll::Ready(Ok(_)) = write(&caller, &[1; 4096]) {}
        assert_eq!(ours.waiting(), CAP);
        assert!(matches!(ours.read(&mut [0; 100]), Took::Bytes(100)));
        assert!(matches!(write(&caller, &[1; 4096]), Poll::Ready(Ok(100))));
    }

    #[test]
    fn a_pair_whose_reading_we_stop_refuses_what_the_caller_writes() {
        let (_s, mut ours, caller) = pair();
        assert!(matches!(write(&caller, b"before"), Poll::Ready(Ok(6))));
        ours.stop();
        assert!(ours.done());
        assert!(matches!(write(&caller, b"after"), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        let buf = &mut [0; 16];
        assert_eq!(read_some(&caller, buf), 3);
        assert!(read(&caller, buf).is_pending(), "what the caller reads has not ended");
    }

    #[test]
    fn the_caller_reads_the_end_after_what_it_was_given() {
        let (_s, mut ours, caller) = pair();
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        ours.end();
        assert!(ours.told() && ours.write(b"abc") == Gave::Refused);
        let buf = &mut [0; 16];
        assert!(read_some(&caller, buf) == 3 && read_some(&caller, buf) == 0);
        assert!(matches!(write(&caller, b"still"), Poll::Ready(Ok(5))));
        assert_eq!(ours.read(buf), Took::Bytes(5));
        caller.shutdown();
        assert_eq!(ours.hangup(), Hangup::Yes);
    }

    #[test]
    fn a_pair_that_we_drop_is_as_one_whose_other_end_closed() {
        let (_s, mut ours, caller) = pair();
        assert!(matches!(write(&caller, b"before"), Poll::Ready(Ok(6))));
        assert_eq!(ours.write(b"abc"), Gave::Bytes(3));
        drop(ours);
        assert!(matches!(write(&caller, b"after"), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe));
        let buf = &mut [0; 16];
        assert!(read_some(&caller, buf) == 3 && read_some(&caller, buf) == 0);
    }
}
