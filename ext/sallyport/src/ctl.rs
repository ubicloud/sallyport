//! This file says what the stack may ask of a listener's socket pair, and
//! what it may take for granted.
//!
//! Ruby's Listener holds one end of the pair and the stack holds the
//! other. The pair keeps messages apart. The stack sends a status, and
//! then each connection as a message that carries the connection's
//! descriptor. Ruby answers each connection that it takes with a message
//! of its own. Each call here says what the stack relies on, and the
//! tests below hold Linux to it.

use crate::sys;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// A listener's backlog is no more than this. With the socket buffer that
/// Linux gives a pair by default, the pair holds this many messages each
/// way, and the status with them
/// (`the_pair_holds_the_messages_of_the_largest_backlog`). So no
/// connection waits for room in the pair there. The buffer is a setting
/// of the system, net.core.wmem_default, and where it is small a
/// connection may wait
/// (`a_pair_that_is_full_takes_no_more_until_ruby_takes_a_connection`).
pub const MAX_BACKLOG: usize = 128;

/// What became of a connection that the stack sent.
#[derive(Debug, PartialEq)]
pub enum Sent {
    /// The pair took it.
    Ok,
    /// The pair has no room for it until Ruby takes a connection.
    Full,
    /// Ruby has closed the listener.
    Gone,
}

// The module "ctl" is this contract as the model "listen" has it. The
// lines of the module are here and beside the calls below, and Ruby's
// part is in listener.rb.
//
// TLA-ctl> \* This is a listener's socket pair as ctl.rs lets the stack see it, with
// TLA-ctl> \* what Ruby may do with its end. A state of the pair is a record with
// TLA-ctl> \* these fields. The kernel keeps the first three, and our end keeps the
// TLA-ctl> \* last.
// TLA-ctl> \*   open        Ruby has not closed the listener
// TLA-ctl> \*   queued      the connections that Ruby was sent and has yet to take
// TLA-ctl> \*   answers     the answers of Ruby that the stack has yet to read
// TLA-ctl> \*   unaccepted  Ctl::unaccepted
// TLA-ctl> EXTENDS Naturals
// TLA-ctl> CONSTANT Holds  \* how many connections the pair holds for Ruby
// TLA-ctl> When(cond, x) == IF cond THEN {x} ELSE {}
// TLA-ctl> New == [open |-> TRUE, queued |-> 0, answers |-> 0, unaccepted |-> 0]
// TLA-ctl> \* Ruby may close the listener at any time.
// TLA-ctl> Closes(c) == When(c.open, [c EXCEPT !.open = FALSE])

/// A Ctl is our end of a listener's pair, and the count of what Ruby has
/// yet to accept.
pub struct Ctl {
    fd: OwnedFd,
    unaccepted: usize,
}

impl Ctl {
    pub fn new(fd: OwnedFd) -> Ctl {
        Ctl { fd, unaccepted: 0 }
    }

    /// Sends the status that is the first message of a listener, and
    /// says whether the pair took it.
    pub fn say(&self, status: u8) -> bool {
        sys::send(self.fd.as_raw_fd(), &[status]) == 1
    }

    // TLA-ctl> \* Ctl::send: what it says, and the pair after a send that the pair took.
    // TLA-ctl> \* The pair takes a connection unless it is full or Ruby has closed it.
    // TLA-ctl> Full(c) == c.queued >= Holds
    // TLA-ctl> Sends(c) == IF ~c.open THEN "gone" ELSE IF Full(c) THEN "full" ELSE "ok"
    // TLA-ctl> Sent(c) == [c EXCEPT !.queued = @ + 1, !.unaccepted = @ + 1]
    /// Sends Ruby a connection: the words that name its peer, and Ruby's
    /// end of the connection's pair. Says what became of it, and counts
    /// it if the pair took it. A pair that is full takes it once Ruby has
    /// taken a connection
    /// (`a_pair_that_is_full_takes_no_more_until_ruby_takes_a_connection`),
    /// and a pair takes none once Ruby has closed the listener
    /// (`a_listener_that_ruby_closed_has_ended`). If Ruby closes the
    /// listener and has not taken the connection, the kernel closes that
    /// end, and the connection is then one whose Ruby has closed
    /// (`a_connection_that_ruby_never_took_is_closed_with_the_listener`).
    pub fn send(&mut self, peer: &str, theirs: &OwnedFd) -> Sent {
        match sys::send_fd(self.fd.as_raw_fd(), peer.as_bytes(), theirs.as_raw_fd()) {
            sys::AGAIN => Sent::Full,
            n if n >= 0 => {
                self.unaccepted += 1;
                Sent::Ok
            }
            _ => Sent::Gone,
        }
    }

    // TLA-ctl> \* Ctl::credit, on a pair that Ruby has not closed.
    // TLA-ctl> Credited(c) == [c EXCEPT !.unaccepted = @ - c.answers, !.answers = 0]
    /// Reads the answers that Ruby has sent, and takes them from the
    /// count. Each answer is a message of its own, however many wait
    /// (`each_answer_is_a_message_of_its_own`). The count is of a pair
    /// that Ruby has not closed. If Ruby closes the listener before it
    /// has taken each connection, the next read gives a reset, and credit
    /// then counts none of the answers. welcome and pump credit a
    /// listener before they look whether Ruby has closed it, and use no
    /// count of one that Ruby has closed.
    pub fn credit(&mut self) {
        while sys::read(self.fd.as_raw_fd(), &mut [0; 16]) > 0 {
            self.unaccepted = self.unaccepted.saturating_sub(1);
        }
    }

    /// Returns how many connections Ruby was sent and had not accepted
    /// when the answers were last read.
    pub fn unaccepted(&self) -> usize {
        self.unaccepted
    }

    // TLA-ctl> \* Ctl::ended
    // TLA-ctl> Ended(c) == ~c.open
    /// Says whether Ruby has closed the listener. The pair then takes no
    /// more (`a_listener_that_ruby_closed_has_ended`).
    pub fn ended(&self) -> bool {
        sys::ended(self.fd.as_raw_fd())
    }

    /// Returns our end as poll takes it. poll reports that there is
    /// something to read when Ruby has answered, and when it has closed
    /// the listener.
    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pair::{Hangup, Pair, PairCalls, Took};
    use crate::tlc::fields;
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixDatagram;

    // The module "ctl" has no configuration: the model "listen" is checked
    // with it. The model "ctls" lets Ruby and the stack make every move and
    // call that "ctl" has, in any order, so that TLC reaches each state
    // that the module allows. `rake conform` has TLC write each step in
    // each of those states, and the last test below makes each step on a
    // pair of the kernel.
    //
    // TLA-ctls> EXTENDS Naturals
    // TLA-ctls> CONSTANTS Holds, Budget
    // TLA-ctls> C == INSTANCE ctl
    // TLA-ctls> VARIABLES c, sent
    // TLA-ctls> \* A step is who makes it, what the call said, and the pair after it.
    // TLA-ctls> Step(name, said, q) == [step |-> name, said |-> said, to |-> q]
    // TLA-ctls> \* Ruby's answers wait in the pair until credit reads them, and "ctl" sets
    // TLA-ctls> \* no bound to them. So the stack sends no more than Budget connections
    // TLA-ctls> \* that the pair takes.
    // TLA-ctls> Moves ==
    // TLA-ctls>        {Step("ruby accepts", "", q) : q \in C!Accepts(c)}
    // TLA-ctls>   \cup {Step("ruby closes", "", q) : q \in C!Closes(c)}
    // TLA-ctls>   \cup C!When(C!Sends(c) # "ok" \/ sent < Budget,
    // TLA-ctls>               Step("send", C!Sends(c), IF C!Sends(c) = "ok" THEN C!Sent(c) ELSE c))
    // TLA-ctls>   \cup {Step("credit", "", q) : q \in C!When(c.open, C!Credited(c))}
    // TLA-ctls> Init == c = C!New /\ sent = 0
    // TLA-ctls> Next == \E m \in Moves : c' = m.to /\ sent' = IF m.said = "ok" THEN sent + 1 ELSE sent
    // TLA-ctls> Spec == Init /\ [][Next]_<<c, sent>>
    // TLA-ctls> \* What the test can see of a pair. The kernel does not keep the budget.
    // TLA-ctls> Seen(q) == [open |-> q.open, queued |-> q.queued, answers |-> q.answers,
    // TLA-ctls>             unaccepted |-> q.unaccepted, ended |-> C!Ended(q)]
    // TLA-ctls> \* tools/tla writes the elements of Steps for the test below. A step from a
    // TLA-ctls> \* new pair says so, and the test finds its way to each state from there.
    // TLA-ctls> Steps == {[holds |-> Holds, new |-> Seen(c) = Seen(C!New), from |-> Seen(c), step |-> m.step,
    // TLA-ctls>            said |-> m.said, to |-> Seen(m.to)] : m \in Moves}
    //
    // TLA-ctls.cfg> SPECIFICATION Spec
    // TLA-ctls.cfg> CONSTANTS Holds = 2
    // TLA-ctls.cfg>   Budget = 4
    // TLA-ctls.cfg/one> Holds = 1

    /// Makes a listener's pair, and returns our end and Ruby's end. std
    /// has no type for a socket of the pair's kind, and UnixDatagram sends
    /// and receives a message on one well enough.
    fn ctl() -> (Ctl, UnixDatagram) {
        let (ours, theirs) = sys::socketpair(libc::SOCK_SEQPACKET).unwrap();
        let ruby = UnixDatagram::from(theirs);
        ruby.set_nonblocking(true).unwrap();
        (Ctl::new(ours), ruby)
    }

    /// Sends a connection on the pair. Returns what became of it, and our
    /// end of the connection.
    fn connection(ours: &mut Ctl) -> (Sent, Pair) {
        let (mine, theirs) = sys::socketpair(libc::SOCK_STREAM).unwrap();
        (ours.send(PEER, &theirs), Pair::new(mine))
    }

    /// The longest words that name a peer.
    const PEER: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535";

    #[test]
    fn the_pair_holds_the_messages_of_the_largest_backlog() {
        let (mut ours, ruby) = ctl();
        assert!(ours.say(0));
        let sent: Vec<(Sent, Pair)> = (0..MAX_BACKLOG).map(|_| connection(&mut ours)).collect();
        assert!(sent.iter().all(|(sent, _)| *sent == Sent::Ok) && ours.unaccepted() == MAX_BACKLOG);
        for _ in 0..MAX_BACKLOG {
            ruby.send(&[0]).unwrap();
        }
        ours.credit();
        assert_eq!(ours.unaccepted(), 0);
    }

    #[test]
    fn a_pair_that_is_full_takes_no_more_until_ruby_takes_a_connection() {
        let (mut ours, ruby) = ctl();
        let mut held = Vec::new();
        loop {
            let (sent, mine) = connection(&mut ours);
            held.push(mine);
            if sent != Sent::Ok {
                assert_eq!(sent, Sent::Full);
                break;
            }
        }
        assert_eq!(ours.unaccepted(), held.len() - 1, "a connection that the pair did not take is not counted");
        ruby.recv(&mut [0; 64]).unwrap();
        assert_eq!(connection(&mut ours).0, Sent::Ok);
    }

    #[test]
    fn each_answer_is_a_message_of_its_own() {
        let (mut ours, ruby) = ctl();
        let _sent: Vec<(Sent, Pair)> = (0..4).map(|_| connection(&mut ours)).collect();
        ours.credit();
        assert_eq!(ours.unaccepted(), 4);
        for _ in 0..3 {
            ruby.send(&[0]).unwrap();
        }
        ours.credit();
        assert_eq!(ours.unaccepted(), 1);
    }

    #[test]
    fn a_listener_that_ruby_closed_has_ended() {
        let (mut ours, ruby) = ctl();
        assert!(!ours.ended() && connection(&mut ours).0 == Sent::Ok && !ours.ended());
        drop(ruby);
        assert!(ours.ended() && connection(&mut ours).0 == Sent::Gone && ours.unaccepted() == 1);
    }

    #[test]
    fn a_connection_that_ruby_never_took_is_closed_with_the_listener() {
        let (mut ours, ruby) = ctl();
        let (sent, mut mine) = connection(&mut ours);
        assert!(sent == Sent::Ok && mine.hangup() == Hangup::No);
        drop(ruby);
        assert!(mine.hangup() == Hangup::Yes && mine.read(&mut [0; 16]) == Took::End);
    }

    /// Takes the next connection from Ruby's end of a listener's pair, and
    /// answers it, as Listener#take does. Closes Ruby's end of the
    /// connection.
    fn take(ruby: &UnixDatagram) -> Result<(), String> {
        let (mut from, mut control) = ([0u8; 64], [0u64; 4]);
        let mut iov = libc::iovec { iov_base: from.as_mut_ptr().cast(), iov_len: from.len() };
        let fd = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = libc::recvmsg(ruby.as_raw_fd(), &raw mut msg, 0);
            if n <= 0 {
                return Err(format!("Ruby read {n}: {}", std::io::Error::last_os_error()));
            }
            let header = libc::CMSG_FIRSTHDR(&raw const msg);
            if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
                return Err("Ruby was sent no connection".to_string());
            }
            OwnedFd::from_raw_fd(libc::CMSG_DATA(header).cast::<RawFd>().read_unaligned())
        };
        drop(fd);
        ruby.send(&[0]).map(drop).map_err(|e| format!("Ruby could not answer: {e}"))
    }

    /// Makes a listener's pair whose end of ours has the least buffer that
    /// Linux gives. It holds a few connections, and as many answers as a
    /// pair with the buffer of the system.
    fn small() -> (Ctl, UnixDatagram) {
        let (ours, ruby) = ctl();
        let least: libc::c_int = 1;
        let size = std::mem::size_of_val(&least) as libc::socklen_t;
        let set =
            unsafe { libc::setsockopt(ours.raw(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const least).cast(), size) };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        (ours, ruby)
    }

    /// A small pair of the kernel that the last test drives as the model
    /// "ctls" says, with Ruby's end, or none once Ruby has closed it. A
    /// connection of the model is one here, or as many as fill the pair
    /// where the pair of the model is full. So the pair of the kernel is
    /// full where that of the model is. The test keeps the sizes of these
    /// groups, and our ends of the connections that Ruby has yet to take.
    struct Kernel {
        ours: Ctl,
        ruby: Option<UnixDatagram>,
        holds: usize,
        full: usize,
        queued: VecDeque<Vec<Pair>>,
        answered: Vec<usize>,
    }

    impl Kernel {
        fn new(holds: usize, full: usize) -> Kernel {
            let (ours, ruby) = small();
            Kernel { ours, ruby: Some(ruby), holds, full, queued: VecDeque::new(), answered: Vec::new() }
        }

        /// Returns how many connections wait for Ruby.
        fn waiting(&self) -> usize {
            self.queued.iter().map(Vec::len).sum()
        }

        /// Makes the step of a line of Steps, and says what came of it
        /// that the line does not say.
        fn step(&mut self, f: &HashMap<String, String>) -> Result<(), String> {
            let said = f["said"].as_str();
            match f["step"].as_str() {
                "send" => {
                    let want = match said {
                        "ok" => Sent::Ok,
                        "full" => Sent::Full,
                        _ => Sent::Gone,
                    };
                    let n = if said == "ok" && f["to.queued"] == self.holds.to_string() {
                        self.full - self.waiting()
                    } else {
                        1
                    };
                    let mut group = Vec::new();
                    for _ in 0..n {
                        let (sent, mine) = connection(&mut self.ours);
                        (sent == want).then_some(()).ok_or(format!("a send gave {sent:?}"))?;
                        group.push(mine);
                    }
                    if want == Sent::Ok {
                        self.queued.push_back(group);
                    }
                }
                "ruby accepts" => {
                    let group = self.queued.pop_front().ok_or("no connection waits for Ruby")?;
                    let ruby = self.ruby.as_ref().ok_or("Ruby has closed the listener")?;
                    for _ in &group {
                        take(ruby)?;
                    }
                    self.answered.push(group.len());
                }
                "ruby closes" => self.ruby = None,
                "credit" => {
                    self.ours.credit();
                    self.answered.clear();
                }
                step => panic!("the model has no step {step}"),
            }
            Ok(())
        }

        /// Says whether the pair is what the half of a line of Steps
        /// under `side` says that it is.
        fn is(&mut self, f: &HashMap<String, String>, side: &str) -> Result<(), String> {
            let (waiting, answers) = (self.waiting(), self.answered.iter().sum::<usize>());
            // Each connection is a message of the same length, and the
            // kernel counts the bytes of each message that waits.
            let unread = self.ruby.as_ref().map_or(0, |ruby| sys::readable(ruby.as_raw_fd()));
            if self.ruby.is_some() && unread != waiting * PEER.len() {
                return Err(format!("{unread} bytes wait for Ruby, and {waiting} connections were sent"));
            }
            let read = sys::readable(self.ours.raw());
            if read != answers {
                return Err(format!("{read} bytes of answers wait, and Ruby answered {answers} connections"));
            }
            let unaccepted = self.ours.unaccepted();
            if unaccepted != waiting + answers {
                return Err(format!("unaccepted is {unaccepted}, and {waiting} wait and {answers} were answered"));
            }
            let hangup = if self.ruby.is_some() { Hangup::No } else { Hangup::Yes };
            if let Some(found) = self.queued.iter_mut().flatten().map(|mine| mine.hangup()).find(|h| *h != hangup) {
                return Err(format!("a connection that waits for Ruby hangs up {found:?}"));
            }
            let flag = |b: bool| b.to_string().to_uppercase();
            let seen = [
                ("open", flag(self.ruby.is_some())),
                ("queued", self.queued.len().to_string()),
                ("answers", self.answered.len().to_string()),
                ("unaccepted", (self.queued.len() + self.answered.len()).to_string()),
                ("ended", flag(self.ours.ended())),
            ];
            for (name, value) in seen {
                let want = &f[&format!("{side}.{name}")];
                if *want != value {
                    return Err(format!("{name} is {value}, and the model has {want}"));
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
    fn the_kernel_does_what_the_module_ctl_says_in_every_state_that_tlc_reaches() {
        // `rake conform` names the file that TLC wrote.
        let Some(path) = std::env::var_os("SALLYPORT_CTL_STEPS") else { return };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() > 50, "TLC reaches more steps than {path:?} has");
        // How many connections a small pair holds. A connection of the
        // model is as many at the most, and the pair must hold the answers
        // to as many connections of the model as wait for credit.
        let most: usize = lines.iter().map(|line| fields(line)["to.answers"].parse().unwrap()).max().unwrap();
        let full = {
            let (mut ours, ruby) = small();
            let held: Vec<Pair> = std::iter::from_fn(|| {
                Some(connection(&mut ours)).filter(|(sent, _)| *sent == Sent::Ok).map(|(_, mine)| mine)
            })
            .collect();
            let answers = std::iter::from_fn(|| ruby.send(&[0]).ok()).count();
            assert!(answers >= most * held.len(), "a pair holds {} connections and {answers} answers", held.len());
            held.len()
        };
        let mut steps = 0;
        let holds: BTreeSet<usize> = lines.iter().map(|line| fields(line)["holds"].parse().unwrap()).collect();
        for holds in holds {
            let edges: Vec<HashMap<String, String>> =
                lines.iter().map(|line| fields(line)).filter(|f| f["holds"] == holds.to_string()).collect();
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
                let mut kernel = Kernel::new(holds, full);
                kernel.is(&edges[way[way.len() - 1]], "from").unwrap_or_else(|e| panic!("a new pair: {e}"));
                for &at in way.iter().rev() {
                    let f = &edges[at];
                    let line = format!("{} {} from {}", f["step"], f["said"], state(f, "from"));
                    kernel.step(f).unwrap_or_else(|e| panic!("{e} in {line}"));
                    kernel.is(f, "to").unwrap_or_else(|e| panic!("{e} after {line}"));
                    steps += 1;
                }
            }
        }
        // `rake conform` stops unless a test prints that it held the kernel
        // to the file.
        println!(
            "{} lines with a pair that holds {full} connections, {steps} steps, held to {}",
            lines.len(),
            std::path::Path::new(&path).display()
        );
    }
}
