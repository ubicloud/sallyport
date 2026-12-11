//! The places in the code where a step of the model wake begins, where a
//! test can stop a thread. `seam!("name")` marks one, and its name is the
//! place that the model gives the thread there. In a build for tests the
//! mark calls `at`, and in any other build it is nothing.
//!
//! A test makes a Schedule and has it hold each of the test's threads.
//! Such a thread waits at each seam until the test lets it take the step
//! that begins there, so that the test takes the steps one at a time and
//! in the order that it chooses. A thread that no schedule holds passes
//! each seam at once, so the other tests run as they would without the
//! seams.
//!
//! A seam may also name what the thread has there, after the name of the
//! seam: `seam!("push", ours, theirs)`. While the thread waits there, the
//! test can look at the descriptors that those hold, which the thread
//! cannot close before it goes on.

use crate::engine::Cmd;
use std::cell::RefCell;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A thread that is let go comes to its next seam in far less time than
/// this. One that does not has stopped where the model has no wait.
const LONGEST: Duration = Duration::from_secs(10);

/// What a test lets a thread do at a seam.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Go {
    /// Take the step that begins at the seam, as far as the next seam.
    Step,
    /// Panic. The thread first waits once more, at the seam "unwind",
    /// and the unwinding is its next step.
    Panic,
}

/// The payload of a panic that a test asked for.
pub struct Injected;

/// A thread may name at a seam anything that holds descriptors.
pub trait Fds {
    /// Adds the descriptors that this holds.
    fn fds(&self, into: &mut Vec<RawFd>);
}

impl Fds for OwnedFd {
    fn fds(&self, into: &mut Vec<RawFd>) {
        into.push(self.as_raw_fd());
    }
}

/// A command holds our end of a caller's pair.
impl Fds for Cmd {
    fn fds(&self, into: &mut Vec<RawFd>) {
        let (Cmd::Connect { fd, .. } | Cmd::Listen { fd, .. } | Cmd::Tell { fd, .. }) = self;
        into.push(fd.as_raw_fd());
    }
}

/// What is left of the commands that the thread has taken.
impl<T: Fds> Fds for std::vec::IntoIter<T> {
    fn fds(&self, into: &mut Vec<RawFd>) {
        self.as_slice().iter().for_each(|has| has.fds(into));
    }
}

/// The threads of one test, and where each of them is.
pub struct Schedule {
    state: Mutex<State>,
    moved: Condvar,
}

struct State {
    /// The seam that each thread waits at, or None while it runs.
    at: Vec<Option<&'static str>>,
    /// What each thread is let do at its seam, until it does it.
    go: Vec<Option<Go>>,
    /// The descriptors that each thread named at its seam.
    fds: Vec<Vec<RawFd>>,
    ended: Vec<bool>,
    /// The test holds the threads no more, and each goes on at once.
    free: bool,
}

impl State {
    fn stopped(&self, who: usize) -> bool {
        self.go[who].is_none() && (self.ended[who] || self.at[who].is_some())
    }
}

thread_local! {
    static HELD: RefCell<Option<(Arc<Schedule>, usize)>> = const { RefCell::new(None) };
}

/// Stops a thread that a schedule holds, until the test lets it go on.
/// The thread has what `has` names, until it goes on.
pub fn at(name: &'static str, has: &[&dyn Fds]) {
    let Some((schedule, who)) = HELD.with(|held| held.borrow().clone()) else { return };
    let mut fds = Vec::new();
    has.iter().for_each(|has| has.fds(&mut fds));
    if schedule.wait(who, name, &fds) == Go::Panic {
        // The thread has the same until it unwinds.
        schedule.wait(who, "unwind", &fds);
        // resume_unwind does not call the panic hook, which would print a
        // message for each panic that a test asks for.
        std::panic::resume_unwind(Box::new(Injected));
    }
}

impl Schedule {
    pub fn new(threads: usize) -> Arc<Schedule> {
        let state = State {
            at: vec![None; threads],
            go: vec![None; threads],
            fds: vec![Vec::new(); threads],
            ended: vec![false; threads],
            free: false,
        };
        Arc::new(Schedule { state: Mutex::new(state), moved: Condvar::new() })
    }

    /// Has the schedule hold this thread, as its thread `who`. The thread
    /// has ended when the guard that this returns is dropped. A thread
    /// drops it last, after what its function dropped, and also when it
    /// panics.
    pub fn hold(self: &Arc<Self>, who: usize) -> Ended {
        HELD.with(|held| *held.borrow_mut() = Some((self.clone(), who)));
        Ended(self.clone(), who)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits until each thread is at a seam or has ended. Returns the seam
    /// of each, or None for one that has ended.
    pub fn settle(&self) -> Vec<Option<&'static str>> {
        self.until(
            |state| (0..state.at.len()).all(|who| state.ended[who] || state.at[who].is_some()),
            "a thread came to no seam",
        );
        self.lock().at.clone()
    }

    /// Returns the descriptors that thread `who` named at the seam that
    /// it waits at. They are open until it goes on.
    pub fn fds(&self, who: usize) -> Vec<RawFd> {
        self.lock().fds[who].clone()
    }

    /// Lets thread `who` go on from its seam, and waits until it has come
    /// to its next seam or ended. Returns that seam, or None.
    pub fn go(&self, who: usize, go: Go) -> Option<&'static str> {
        self.grant(who, go);
        self.until(|state| state.stopped(who), "a thread came to no seam");
        self.lock().at[who]
    }

    /// Lets thread `who` go on from its seam, and says whether it comes to
    /// its next seam or ends within `wait`. A thread that does not is
    /// waiting between the two, and goes on once something lets it.
    pub fn nudge(&self, who: usize, wait: Duration) -> bool {
        self.grant(who, Go::Step);
        self.within(wait, |state| state.stopped(who))
    }

    /// Says whether thread `who` has gone on as it was let, and has come
    /// to its next seam or ended.
    pub fn stopped(&self, who: usize) -> bool {
        self.lock().stopped(who)
    }

    fn grant(&self, who: usize, go: Go) {
        let mut state = self.lock();
        assert!(state.at[who].is_some(), "thread {who} is let go, and it is at no seam");
        state.go[who] = Some(go);
        drop(state);
        self.moved.notify_all();
    }

    /// Lets every thread go on, now and at each seam that it comes to.
    pub fn free(&self) {
        self.lock().free = true;
        self.moved.notify_all();
    }

    /// Lets every thread go on, and waits until each has ended.
    pub fn end(&self) {
        self.free();
        self.until(|state| state.ended.iter().all(|&ended| ended), "a thread did not end");
    }

    /// Says whether the test has let every thread go on.
    pub fn is_free(&self) -> bool {
        self.lock().free
    }

    fn until(&self, done: impl Fn(&State) -> bool, what: &str) {
        if !self.within(LONGEST, done) {
            panic!("{what} in {LONGEST:?}, and the threads are at {:?}", self.lock().at);
        }
    }

    /// Waits until `done` holds, for as long as `wait` at the most, and
    /// says whether it held.
    fn within(&self, wait: Duration, done: impl Fn(&State) -> bool) -> bool {
        let deadline = Instant::now() + wait;
        let mut state = self.lock();
        while !done(&state) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else { return false };
            state = self.moved.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }

    /// The thread `who` waits at a seam until the test lets it go on.
    fn wait(&self, who: usize, name: &'static str, fds: &[RawFd]) -> Go {
        let mut state = self.lock();
        state.at[who] = Some(name);
        state.fds[who] = fds.to_vec();
        self.moved.notify_all();
        loop {
            let go = if state.free { Some(Go::Step) } else { state.go[who].take() };
            if let Some(go) = go {
                state.at[who] = None;
                state.fds[who].clear();
                return go;
            }
            state = self.moved.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// A thread of a schedule that is dropped has ended.
pub struct Ended(Arc<Schedule>, usize);

impl Drop for Ended {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.ended[self.1] = true;
        state.at[self.1] = None;
        state.fds[self.1].clear();
        drop(state);
        self.0.moved.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_thread_waits_at_each_seam_and_another_passes() {
        let schedule = Schedule::new(2);
        let log = Arc::new(Mutex::new(Vec::new()));
        let threads: Vec<_> = (0..2)
            .map(|who| {
                let (schedule, log) = (schedule.clone(), log.clone());
                std::thread::spawn(move || {
                    let _ended = schedule.hold(who);
                    at("one", &[]);
                    log.lock().unwrap().push((who, 1));
                    at("two", &[]);
                    log.lock().unwrap().push((who, 2));
                })
            })
            .collect();
        assert_eq!(schedule.settle(), [Some("one"), Some("one")]);
        // This thread is not held.
        at("one", &[]);
        assert_eq!(schedule.go(1, Go::Step), Some("two"));
        assert_eq!(schedule.go(0, Go::Step), Some("two"));
        assert_eq!(schedule.go(1, Go::Step), None);
        assert_eq!(*log.lock().unwrap(), [(1, 1), (0, 1), (1, 2)]);
        assert_eq!(schedule.go(0, Go::Panic), Some("unwind"));
        assert_eq!(*log.lock().unwrap(), [(1, 1), (0, 1), (1, 2)]);
        assert_eq!(schedule.go(0, Go::Step), None);
        let mut ended = threads.into_iter().map(|thread| thread.join());
        assert!(ended.next().unwrap().unwrap_err().is::<Injected>());
        ended.next().unwrap().unwrap();
    }

    #[test]
    fn a_thread_that_waits_between_two_seams_is_seen_to() {
        let schedule = Schedule::new(1);
        let (send, receive) = std::sync::mpsc::channel::<()>();
        let thread = {
            let schedule = schedule.clone();
            std::thread::spawn(move || {
                let _ended = schedule.hold(0);
                at("one", &[]);
                receive.recv().unwrap();
                at("two", &[]);
            })
        };
        assert_eq!(schedule.settle(), [Some("one")]);
        assert!(!schedule.nudge(0, Duration::from_millis(20)));
        assert!(!schedule.stopped(0));
        send.send(()).unwrap();
        assert_eq!(schedule.settle(), [Some("two")]);
        assert!(schedule.nudge(0, LONGEST));
        thread.join().unwrap();
    }

    #[test]
    fn a_schedule_that_is_freed_lets_its_threads_go_on() {
        let schedule = Schedule::new(1);
        let thread = {
            let schedule = schedule.clone();
            std::thread::spawn(move || {
                let _ended = schedule.hold(0);
                at("one", &[]);
                at("two", &[]);
            })
        };
        assert_eq!(schedule.settle(), [Some("one")]);
        schedule.free();
        thread.join().unwrap();
        assert_eq!(schedule.settle(), [None]);
    }

    #[test]
    fn a_thread_names_what_it_has_at_a_seam() {
        let schedule = Schedule::new(1);
        let thread = {
            let schedule = schedule.clone();
            std::thread::spawn(move || {
                let _ended = schedule.hold(0);
                let (one, two) = (crate::sys::eventfd().unwrap(), crate::sys::eventfd().unwrap());
                at("one", &[&one, &two]);
                drop(one);
                at("two", &[]);
            })
        };
        assert_eq!(schedule.settle(), [Some("one")]);
        let fds = schedule.fds(0);
        assert_eq!(fds.len(), 2);
        assert!(fds.iter().all(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1));
        assert_eq!(schedule.go(0, Go::Step), Some("two"));
        assert_eq!(schedule.fds(0), []);
        assert_eq!(schedule.go(0, Go::Step), None);
        thread.join().unwrap();
    }
}
