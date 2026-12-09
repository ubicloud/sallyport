//! Holds two sockets to the steps of a model.
//!
//! A model in TLA+ says what a socket may do when it is dispatched, when a
//! timer of it expires, and when a segment arrives. TLC writes the steps of
//! that model to a file, and the variable `TCP_MODEL_STEPS` names the file.
//! Whatever a socket does must be a step of the file. The test has two
//! rules of its own for what a socket may do. The model has the numbers of
//! octets and not the octets, so the octets that a socket sends, takes,
//! holds and gives to a program must be those of the stream. The model has
//! no clock, so no timer of a socket may be due after an event.
//!
//! The test has two parts. The first joins two sockets by a path, as the
//! model does. Where a socket of the code can have the sizes of the ends,
//! the two sockets begin with a handshake on that path. They must then be
//! the sockets of the model when the handshake is over. Elsewhere the test
//! makes them in that state. From each state that it brings them to, it
//! tries each event that the path allows. So it is of the states that two
//! sockets bring each other to. Those are fewer than the states of the
//! model, which allows a socket more than the code does. The second part
//! takes each step of the file, makes a socket that is in the state of the
//! step, and has the event of the step happen to it. Where the model has a
//! step for the socket afterwards, the test then dispatches it once more,
//! which shows what the event left in it that the model does not name. So
//! the second part is of each state that the model reaches, but the socket
//! was made by hand: what the model does not say of a socket is as it is in
//! a new one, but for the place where a buffer begins in its storage.
//!
//! The test goes one way: it shows nothing of an outcome that the model
//! allows and no socket takes.
//!
//! A line of the file is a record, as TLC prints one. Its field `c` is the
//! constants of a configuration of the model, and its field `act` names
//! the step. A size of `c` is one number, or a record that has a number for
//! each end. The other fields are these, where `k` is a socket, `g` a
//! segment and `e` an end, "a" or "b":
//!
//! - `new` has `e`, and `k`, the socket of that end when the handshake is
//!   over. End "a" made the connection.
//! - `path` has `way`, the count of segments on their way from each end,
//!   and `lost`, the count of segments that the path has lost. `expires`
//!   says that a timer may expire, and `loses` that the path may lose a
//!   segment.
//! - `dispatch`, `timer`, `tick` and `read` have `e`, `k` and `outs`. An
//!   element of `outs` is the socket afterwards and the segments that it
//!   sent. A tick is the end of the second in which a socket sends no
//!   other challenge ACK. A read is the program of an end in `c.reads`,
//!   which reads all that the socket has for it.
//! - `deliver` has `e`, `k`, `g`, the segment that arrives, and `outs`.
//!
//! A step that has no `e` is of either end. The test makes the socket of
//! such a step at end "a".
//!
//! The test gives a socket and a segment with the fields that those of the
//! file have, and with no other. So it can learn to give a field before a
//! model has it. To make a socket, it reads each field that it knows from a
//! socket of the file.
//!
//! A sequence number of the model counts the octets of a stream from 0.
//! The model has no clock. A timer expires when the path says that one
//! may, and the second after a challenge ACK ends at any time. The second
//! part has no path: the file has a `timer` step wherever a timer runs,
//! and the timer of a made socket expires for each.

use super::*;
use core::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::string::String;

/// A value of TLA+.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
    Set(BTreeSet<Value>),
    Seq(Vec<Value>),
    Rec(BTreeMap<String, Value>),
}

impl Value {
    fn rec<const N: usize>(fields: [(&str, Value); N]) -> Value {
        Value::Rec(
            fields
                .into_iter()
                .map(|(name, value)| (name.into(), value))
                .collect(),
        )
    }

    fn str(text: &str) -> Value {
        Value::Str(text.into())
    }

    fn field(&self, name: &str) -> &Value {
        match self {
            Value::Rec(fields) => fields
                .get(name)
                .unwrap_or_else(|| panic!("no field {name} in {self}")),
            _ => panic!("{self} is no record"),
        }
    }

    fn int(&self, name: &str) -> i64 {
        match self.field(name) {
            Value::Int(n) => *n,
            other => panic!("{name} is {other}, and no number"),
        }
    }

    fn bool(&self, name: &str) -> bool {
        match self.field(name) {
            Value::Bool(b) => *b,
            other => panic!("{name} is {other}, and no boolean"),
        }
    }

    fn text(&self, name: &str) -> &str {
        match self.field(name) {
            Value::Str(text) => text,
            other => panic!("{name} is {other}, and no string"),
        }
    }

    fn set(&self, name: &str) -> &BTreeSet<Value> {
        match self.field(name) {
            Value::Set(set) => set,
            other => panic!("{name} is {other}, and no set"),
        }
    }

    /// The record without the fields that `names` gives, and a record of
    /// those fields.
    fn part(self, names: &[&str]) -> (Value, Value) {
        let Value::Rec(mut rest) = self else {
            panic!("{self} is no record")
        };
        let taken = names
            .iter()
            .map(|name| {
                let value = rest
                    .remove(*name)
                    .unwrap_or_else(|| panic!("no field {name}"));
                ((*name).into(), value)
            })
            .collect();
        (Value::Rec(rest), Value::Rec(taken))
    }

    /// The names of the fields of a record.
    fn names(&self) -> BTreeSet<String> {
        match self {
            Value::Rec(fields) => fields.keys().cloned().collect(),
            _ => panic!("{self} is no record"),
        }
    }

    /// The record with the fields that `names` gives, and no other.
    fn only(self, names: &BTreeSet<String>) -> Value {
        let Value::Rec(mut fields) = self else {
            panic!("{self} is no record")
        };
        for name in names {
            assert!(fields.contains_key(name), "the test gives no field {name}");
        }
        fields.retain(|name, _| names.contains(name));
        Value::Rec(fields)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fn list<T>(
            f: &mut fmt::Formatter,
            (open, close): (&str, &str),
            items: impl Iterator<Item = T>,
            item: impl Fn(&mut fmt::Formatter, T) -> fmt::Result,
        ) -> fmt::Result {
            write!(f, "{open}")?;
            for (at, each) in items.enumerate() {
                if at > 0 {
                    write!(f, ", ")?;
                }
                item(f, each)?;
            }
            write!(f, "{close}")
        }
        match self {
            Value::Bool(b) => write!(f, "{}", if *b { "TRUE" } else { "FALSE" }),
            Value::Int(n) => write!(f, "{n}"),
            Value::Str(text) => write!(f, "\"{text}\""),
            Value::Set(set) => list(f, ("{", "}"), set.iter(), |f, v| write!(f, "{v}")),
            Value::Seq(seq) => list(f, ("<<", ">>"), seq.iter(), |f, v| write!(f, "{v}")),
            Value::Rec(fields) => list(f, ("[", "]"), fields.iter(), |f, (name, v)| {
                write!(f, "{name} |-> {v}")
            }),
        }
    }
}

/// Reads values from text that TLC printed.
struct Text<'a> {
    rest: &'a str,
}

impl<'a> Text<'a> {
    fn eat(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start();
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, token: &str) {
        assert!(self.eat(token), "no {token} at {:?}", self.rest);
    }

    /// The text up to the first character that `ends` is true of.
    fn run(&mut self, ends: impl Fn(char) -> bool) -> &'a str {
        self.rest = self.rest.trim_start();
        let (run, rest) = self
            .rest
            .split_at(self.rest.find(ends).unwrap_or(self.rest.len()));
        assert!(!run.is_empty(), "no value at {rest:?}");
        self.rest = rest;
        run
    }

    /// Items with commas between them, up to `close`.
    fn items(&mut self, close: &str, mut item: impl FnMut(&mut Self)) {
        if self.eat(close) {
            return;
        }
        loop {
            item(self);
            if self.eat(close) {
                return;
            }
            self.expect(",");
        }
    }

    fn value(&mut self) -> Value {
        if self.eat("[") {
            let mut fields = BTreeMap::new();
            self.items("]", |text| {
                let name = text.run(|c| !c.is_alphanumeric() && c != '_');
                text.expect("|->");
                fields.insert(name.into(), text.value());
            });
            Value::Rec(fields)
        } else if self.eat("{") {
            let mut set = BTreeSet::new();
            self.items("}", |text| {
                set.insert(text.value());
            });
            Value::Set(set)
        } else if self.eat("<<") {
            let mut seq = Vec::new();
            self.items(">>", |text| seq.push(text.value()));
            Value::Seq(seq)
        } else if self.eat("\"") {
            let (text, rest) = self.rest.split_once('"').expect("the end of a string");
            self.rest = rest;
            Value::str(text)
        } else if self.eat("TRUE") {
            Value::Bool(true)
        } else if self.eat("FALSE") {
            Value::Bool(false)
        } else {
            let digits = self.run(|c| !c.is_ascii_digit());
            Value::Int(digits.parse().expect("a number"))
        }
    }
}

/// The steps of the file. A step is found by the fields that say when it
/// applies, and gives the fields that say what the model allows then.
struct Steps {
    found: HashMap<Value, (usize, Value)>,
    /// The configuration and the name of the step of each line.
    lines: Vec<(Value, String)>,
    /// The lines that the test has asked for.
    met: RefCell<HashSet<usize>>,
    /// The names of the fields that a socket of the file has, and those of
    /// a segment. The test gives a socket and a segment with those fields
    /// alone.
    socket: BTreeSet<String>,
    segment: Option<BTreeSet<String>>,
    /// Whether the steps of a socket name its end.
    ends: bool,
}

impl Steps {
    fn read(file: &str) -> Steps {
        let mut steps = Steps {
            found: HashMap::new(),
            lines: Vec::new(),
            met: RefCell::new(HashSet::new()),
            socket: BTreeSet::new(),
            segment: None,
            ends: false,
        };
        for (at, line) in file.lines().enumerate() {
            let mut text = Text { rest: line };
            let step = text.value();
            assert!(
                text.rest.trim().is_empty(),
                "line {} goes on: {:?}",
                at + 1,
                text.rest
            );
            steps
                .lines
                .push((step.field("c").clone(), step.text("act").into()));
            let (when, allows) = match step.text("act") {
                "new" => {
                    steps.socket = step.field("k").names();
                    step.part(&["k"])
                }
                "deliver" => {
                    steps.segment = Some(step.field("g").names());
                    steps.ends |= step.names().contains("e");
                    step.part(&["outs"])
                }
                "path" => step.part(&["expires", "loses"]),
                _ => {
                    steps.ends |= step.names().contains("e");
                    step.part(&["outs"])
                }
            };
            let twice = steps.found.insert(when, (at, allows));
            assert!(
                twice.is_none(),
                "line {} is a step that an earlier line gave",
                at + 1
            );
        }
        steps
    }

    /// The configurations, in the order of the file.
    fn configurations(&self) -> Vec<Value> {
        let mut all: Vec<Value> = Vec::new();
        for (c, _) in &self.lines {
            if !all.contains(c) {
                all.push(c.clone());
            }
        }
        all
    }

    fn find(&self, c: &Value, act: &str, when: &[(&str, Value)]) -> Option<&Value> {
        let mut key = BTreeMap::from([("c".into(), c.clone()), ("act".into(), Value::str(act))]);
        key.extend(
            when.iter()
                .map(|(name, value)| ((*name).into(), value.clone())),
        );
        let (line, allows) = self.found.get(&Value::Rec(key))?;
        self.met.borrow_mut().insert(*line);
        Some(allows)
    }

    /// Of the steps of a configuration, how many the test asked for, by
    /// the name of the step.
    fn met(&self, c: &Value) -> String {
        let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (at, (of, act)) in self.lines.iter().enumerate() {
            if of == c {
                let (met, all) = counts.entry(act).or_default();
                *met += usize::from(self.met.borrow().contains(&at));
                *all += 1;
            }
        }
        let counts = counts
            .iter()
            .map(|(act, (met, all))| format!("{act} {met} of {all}"));
        counts.collect::<Vec<_>>().join(", ")
    }
}

/// The names of the ends in the model. End "a" made the connection.
const ENDS: [&str; 2] = ["a", "b"];

/// The size `name` of the configuration `c` at the end `e`.
fn size(c: &Value, name: &str, e: usize) -> i64 {
    match c.field(name) {
        Value::Int(n) => *n,
        sizes => sizes.int(ENDS[e]),
    }
}

/// The function gives the value of the octet that the stream of the end
/// `e` has at the sequence number `at`.
fn octet(e: usize, at: i64) -> u8 {
    [b'a', b'A'][e] + (at % 26) as u8
}

/// A segment as a socket sent it.
#[derive(Clone, Debug)]
struct Segment {
    control: TcpControl,
    seq_number: TcpSeqNumber,
    ack_number: TcpSeqNumber,
    window_len: u16,
    payload: Vec<u8>,
}

impl Segment {
    fn of(repr: &TcpRepr) -> Segment {
        assert!(
            matches!(repr.control, TcpControl::None | TcpControl::Psh)
                && repr.window_scale.is_none()
                && repr.max_seg_size.is_none()
                && !repr.sack_permitted
                && repr.sack_ranges == [None, None, None]
                && repr.timestamp.is_none(),
            "the model has no such segment: {repr}"
        );
        Segment {
            control: repr.control,
            seq_number: repr.seq_number,
            ack_number: repr.ack_number.expect("an ACK"),
            window_len: repr.window_len,
            payload: repr.payload.into(),
        }
    }
}

struct End {
    socket: Socket<'static>,
    /// Each end has a clock of its own, since the model has no clock. It
    /// goes on only when the timer of the socket expires.
    now: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dispatch,
    Timer,
    Deliver,
    Tick,
    Read,
}

/// An event at an end. `lose` says that the path loses the segment that
/// the socket then sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Event {
    kind: Kind,
    e: usize,
    lose: bool,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let lost = if self.lose {
            ", and the path loses the segment"
        } else {
            ""
        };
        write!(f, "{:?} at {}{lost}", self.kind, ENDS[self.e])
    }
}

/// Two sockets, and the path between them.
struct World<'a> {
    steps: &'a Steps,
    c: &'a Value,
    /// The count of bits by which each end scales the window that it tells
    /// of.
    shifts: [u8; 2],
    /// The socket of each end in the model when the handshake is over.
    new: [&'a Value; 2],
    ends: [End; 2],
    /// The segments on their way from each end, the oldest first.
    way: [VecDeque<Segment>; 2],
    lost: i64,
}

impl<'a> World<'a> {
    /// The first sequence number of the stream of each end. Under test, the
    /// code gives the same number to each socket that it makes. So the test
    /// gives each end of a handshake a number of its own, and a socket that
    /// mixes up the two streams then fails.
    const FIRST: [TcpSeqNumber; 2] = [
        TcpSeqNumber(LOCAL_SEQ.0 + 1),
        TcpSeqNumber(REMOTE_SEQ.0 + 1),
    ];

    /// This turns the code's sequence number of an octet in the stream of
    /// the end `e` into the model's number for that octet.
    fn number(e: usize, at: TcpSeqNumber) -> i64 {
        i64::from(at.0.wrapping_sub(Self::FIRST[e].0))
    }

    /// A socket that has sent no segment begins its stream after `seq`, in
    /// place of the number that the code chose.
    fn begin(socket: &mut Socket<'static>, seq: TcpSeqNumber) {
        socket.local_seq_no = seq;
        socket.remote_last_seq = seq;
        socket.remote_max_seq = seq;
    }

    /// The function gives the count of bits by which the unit of an end
    /// scales the window that the end tells of.
    fn shift(c: &Value, e: usize) -> u8 {
        let unit = size(c, "unit", e);
        assert!(
            unit.count_ones() == 1,
            "a unit of {unit} octets is no scale of a window"
        );
        unit.trailing_zeros() as u8
    }

    /// Puts octets into an empty buffer. The buffer begins one octet into
    /// its storage, so that what it holds can go around the end of the
    /// storage.
    fn fill(buffer: &mut SocketBuffer<'static>, data: &[u8]) {
        if buffer.capacity() > 0 {
            buffer.enqueue_unallocated(1);
            buffer.dequeue_allocated(1);
        }
        assert_eq!(buffer.write_unallocated(0, data), data.len());
        buffer.enqueue_unallocated(data.len());
    }

    /// A socket of an end that is in the state `k` of the model. `edge` says
    /// that the socket remembers an edge of its window, and `dups` is the count
    /// of duplicate ACKs that it has had. The model says only whether they are
    /// three. Most configurations have sizes that no handshake gives: the scale
    /// of a window comes from the size of the buffer, and the least MSS is more
    /// than they have. So the fields are set here. What the model does not say
    /// of a socket is as it is in a new one: the congestion window and the
    /// estimate of the round-trip time. Only the buffers differ, as `fill`
    /// says.
    fn end(c: &Value, e: usize, k: &Value, edge: bool, dups: u8) -> End {
        let shift = Self::shift(c, e);
        let (own, other) = (Self::FIRST[e], Self::FIRST[1 - e]);
        let now = Instant::ZERO;
        let rx_buffer = SocketBuffer::new(vec![0; size(c, "room", e) as usize]);
        let tx_buffer = SocketBuffer::new(vec![0; size(c, "data", e) as usize]);
        let mut s = Socket::new(rx_buffer, tx_buffer);
        s.set_ack_delay(None);
        s.set_nagle_enabled(false);
        s.state = State::Established;
        s.tuple = Some(TUPLE);
        s.local_seq_no = own + k.int("una") as usize;
        s.remote_last_seq = own + k.int("nxt") as usize;
        s.remote_max_seq = own + k.int("max") as usize;
        s.local_rx_last_ack = Some(s.local_seq_no);
        s.local_rx_dup_acks = dups;
        s.remote_seq_no = other + k.int("read") as usize;
        s.remote_last_ts = Some(now);
        s.remote_mss = size(c, "mss", e) as usize;
        s.congestion_controller.inner_mut().set_mss(s.remote_mss);
        s.remote_win_scale = Some(Self::shift(c, 1 - e));
        s.remote_win_len = k.int("win") as usize;
        s.remote_win_shift = shift;
        // The transmit buffer has the octets that are not acknowledged.
        let data: Vec<u8> = (k.int("una")..size(c, "data", e))
            .map(|at| octet(e, at))
            .collect();
        Self::fill(&mut s.tx_buffer, &data);
        // The receive buffer has the octets that the program has not read,
        // and beyond them the octets that came out of order.
        let (read, rcv) = (k.int("read"), k.int("rcv"));
        let taken: Vec<u8> = (read..rcv).map(|at| octet(1 - e, at)).collect();
        Self::fill(&mut s.rx_buffer, &taken);
        for held in k.set("held") {
            let Value::Int(held) = held else {
                panic!("{held} is no number of an octet")
            };
            let at = (held - rcv) as usize;
            assert_eq!(s.rx_buffer.write_unallocated(at, &[octet(1 - e, *held)]), 1);
            s.assembler.add(at, 1).unwrap();
        }
        // The last segment that was no probe acknowledged the octets before
        // `ack`, and told of a window that ends at `told`. A socket that owes
        // an ACK has taken octets since. The model does not say how many, and
        // the code asks only whether it has.
        let told = k.int("told");
        let unit = size(c, "unit", e);
        let ack = if k.bool("owes") {
            let ack = (0..rcv).rev().find(|ack| (told - ack) % unit == 0);
            ack.unwrap_or_else(|| panic!("no socket owes an ACK and has told of {told}: {k}"))
        } else {
            rcv
        };
        s.remote_last_ack = Some(other + ack as usize);
        s.remote_last_win = ((told - ack) >> shift) as u16;
        s.remote_adv_edge = edge.then(|| other + k.int("far") as usize);
        let wait = s.rtte.retransmission_timeout();
        s.timer = match k.text("timer") {
            "idle" => Timer::new(),
            "rto" => Timer::Retransmit {
                expires_at: now + wait,
            },
            "fast" => Timer::FastRetransmit,
            "probe" => Timer::ZeroWindowProbe {
                expires_at: now + wait,
                delay: wait,
            },
            timer => panic!("the test knows no timer {timer}"),
        };
        if k.bool("hush") {
            s.challenge_ack_timer = now + Duration::from_secs(1);
        }
        End { socket: s, now }
    }

    fn of(steps: &'a Steps, c: &'a Value, new: [&'a Value; 2], ends: [End; 2]) -> World<'a> {
        World {
            steps,
            c,
            shifts: [0, 1].map(|e| Self::shift(c, e)),
            new,
            ends,
            way: [VecDeque::new(), VecDeque::new()],
            lost: 0,
        }
    }

    /// The sockets when the handshake is over. A handshake makes them where
    /// it can, and the test makes them elsewhere, by what the model says of
    /// them. The end that took the connection has then sent its SYN-ACK
    /// alone, and a socket remembers no edge of a window for a SYN.
    fn new(steps: &'a Steps, c: &'a Value, new: [&'a Value; 2], cx: &mut Context) -> World<'a> {
        Self::shaken(steps, c, new, cx).unwrap_or_else(|| {
            let ends = [0, 1].map(|e| Self::end(c, e, new[e], e == 0, 0));
            Self::of(steps, c, new, ends)
        })
    }

    /// Two sockets that a handshake on the path joins, each with the octets
    /// of its end. A socket of the code takes the unit of its window from the
    /// size of its buffer, and takes no MSS below `MIN_REMOTE_MSS`. So the
    /// answer is none where the sizes of the configuration differ from what
    /// a handshake can give. The path sets the MSS of a SYN to that of the
    /// configuration, as a router that clamps the MSS does, and takes out the
    /// offer of selective ACKs, as the library does.
    fn shaken(
        steps: &'a Steps,
        c: &'a Value,
        new: [&'a Value; 2],
        cx: &mut Context,
    ) -> Option<World<'a>> {
        let mut sockets = [0, 1].map(|e| {
            let rx_buffer = SocketBuffer::new(vec![0; size(c, "room", e) as usize]);
            let tx_buffer = SocketBuffer::new(vec![0; size(c, "data", e) as usize]);
            let mut s = Socket::new(rx_buffer, tx_buffer);
            s.set_ack_delay(None);
            s.set_nagle_enabled(false);
            s
        });
        let can = |e: usize| {
            sockets[e].remote_win_shift == Self::shift(c, e)
                && size(c, "mss", e) as usize >= MIN_REMOTE_MSS
        };
        if !(can(0) && can(1)) {
            return None;
        }
        cx.set_now(Instant::ZERO);
        sockets[0].connect(cx, REMOTE_END, LOCAL_END).unwrap();
        Self::begin(&mut sockets[0], LOCAL_SEQ);
        sockets[1].listen(LISTEN_END).unwrap();
        // The SYN, the SYN-ACK, and the ACK of the SYN-ACK.
        let mut answer = None;
        for e in [0, 1, 0] {
            let sent = answer.take().unwrap_or_else(|| {
                let mut sent = None;
                let result: Result<(), ()> = sockets[e].dispatch(cx, |_, _, (_, repr)| {
                    assert!(repr.payload.is_empty());
                    sent = Some(TcpRepr {
                        payload: &[],
                        ..repr
                    });
                    Ok(())
                });
                result.unwrap();
                sent.expect("a segment of the handshake")
            });
            let sent = match sent.control {
                TcpControl::Syn => TcpRepr {
                    max_seg_size: Some(size(c, "mss", 1 - e) as u16),
                    sack_permitted: false,
                    ..sent
                },
                _ => sent,
            };
            answer = Self::arrive(cx, &mut sockets[1 - e], &sent).map(|(_, repr)| repr);
            // The SYN has come to "b", which has chosen the number of its
            // SYN-ACK and has not sent it yet.
            if e == 0 && sent.control == TcpControl::Syn {
                Self::begin(&mut sockets[1], REMOTE_SEQ);
            }
        }
        assert!(answer.is_none(), "an answer to the ACK of the SYN-ACK");
        for e in 0..2 {
            assert_eq!(sockets[e].state, State::Established);
            let data: Vec<u8> = (0..size(c, "data", e)).map(|at| octet(e, at)).collect();
            assert_eq!(sockets[e].send_slice(&data), Ok(data.len()));
        }
        let first = sockets.each_ref().map(|s| s.local_seq_no);
        assert_eq!(first, Self::FIRST, "the first numbers of the handshake");
        let ends = sockets.map(|socket| End {
            socket,
            now: Instant::ZERO,
        });
        Some(Self::of(steps, c, new, ends))
    }

    /// The end `e` has a socket that is in the state `k`, and the other end
    /// has a new one.
    fn made(
        steps: &'a Steps,
        c: &'a Value,
        new: [&'a Value; 2],
        e: usize,
        k: &Value,
        dups: u8,
    ) -> World<'a> {
        let ends = [0, 1].map(|end| match end == e {
            true => Self::end(c, end, k, true, dups),
            false => Self::end(c, end, new[end], end == 0, 0),
        });
        Self::of(steps, c, new, ends)
    }

    /// When the timer of a socket expires, if one runs.
    fn expiry(&self, e: usize) -> Option<Instant> {
        match self.ends[e].socket.timer {
            Timer::Retransmit { expires_at } | Timer::ZeroWindowProbe { expires_at, .. } => {
                Some(expires_at)
            }
            _ => None,
        }
    }

    /// The socket of the model that the socket of an end is.
    fn socket(&self, e: usize) -> Value {
        let End { socket: s, now } = &self.ends[e];
        assert_eq!(s.state, State::Established);
        let read = Self::number(1 - e, s.remote_seq_no);
        let rcv = read + s.rx_buffer.len() as i64;
        let held = s.assembler.iter_data().flat_map(|(from, to)| from..to);
        let told = s.remote_last_ack.expect("a segment was sent")
            + ((s.remote_last_win as usize) << self.shifts[e]);
        let timer = match s.timer {
            Timer::Idle { .. } => "idle",
            Timer::Retransmit { .. } => "rto",
            Timer::FastRetransmit => "fast",
            Timer::ZeroWindowProbe { .. } => "probe",
            Timer::Close { .. } => panic!("no socket of the model closes"),
        };
        // The model has an edge from the start, where the code has none
        // until the socket sends a segment that is no SYN.
        let far = match s.remote_adv_edge {
            Some(edge) => Self::number(1 - e, edge),
            None => self.new[e].int("far"),
        };
        Value::rec([
            ("una", Value::Int(Self::number(e, s.local_seq_no))),
            ("nxt", Value::Int(Self::number(e, s.remote_last_seq))),
            ("max", Value::Int(Self::number(e, s.remote_max_seq))),
            ("win", Value::Int(s.remote_win_len as i64)),
            ("timer", Value::str(timer)),
            ("dup", Value::Bool(s.local_rx_dup_acks >= 3)),
            ("rcv", Value::Int(rcv)),
            (
                "held",
                Value::Set(held.map(|at| Value::Int(rcv + at as i64)).collect()),
            ),
            ("read", Value::Int(read)),
            ("owes", Value::Bool(s.ack_to_transmit())),
            ("told", Value::Int(Self::number(1 - e, told))),
            ("far", Value::Int(far)),
            ("hush", Value::Bool(*now < s.challenge_ack_timer)),
        ])
        .only(&self.steps.socket)
    }

    /// The segment of the model that a segment from an end is.
    fn segment(&self, e: usize, sent: &Segment) -> Value {
        let all = Value::rec([
            ("seq", Value::Int(Self::number(e, sent.seq_number))),
            ("len", Value::Int(sent.payload.len() as i64)),
            ("ack", Value::Int(Self::number(1 - e, sent.ack_number))),
            (
                "win",
                Value::Int(i64::from(sent.window_len) << self.shifts[e]),
            ),
        ]);
        match &self.steps.segment {
            Some(names) => all.only(names),
            None => all,
        }
    }

    /// The segment from an end that a segment of the model is.
    fn arriving(&self, e: usize, g: &Value) -> Segment {
        let (seq, len) = (g.int("seq"), g.int("len"));
        let segment = Segment {
            control: TcpControl::None,
            seq_number: Self::FIRST[e] + seq as usize,
            ack_number: Self::FIRST[1 - e] + g.int("ack") as usize,
            window_len: (g.int("win") >> self.shifts[e]) as u16,
            payload: (seq..seq + len).map(|at| octet(e, at)).collect(),
        };
        assert_eq!(self.segment(e, &segment), *g, "the segment that was made");
        segment
    }

    /// The state of the sockets and of the path. The search goes on from a
    /// state once. The state has the socket of the model for each end, and
    /// what else of a socket changes what it does next: the count of
    /// duplicate ACKs, the ACK number that they repeat, whether a fast
    /// retransmission is pending, and the congestion window. A window of as
    /// many octets as an end has to send limits nothing, and counts as any
    /// wider one. The state leaves out the clock, the estimate of the
    /// round-trip time and the rest of the congestion controller. Those
    /// change the time of a timer and how the congestion window grows, so
    /// the search can miss a state that they alone lead to.
    fn state(&self) -> String {
        let ends = [0, 1].map(|e| {
            let s = &self.ends[e].socket;
            let data = size(self.c, "data", e) as usize;
            let rest = (
                s.local_rx_dup_acks.min(4),
                s.pending_fast_retransmit,
                s.local_rx_last_ack.map(|at| Self::number(e, at)),
                s.congestion_controller.inner().window().min(data),
            );
            let way = self.way[e]
                .iter()
                .map(|sent| (self.segment(e, sent), sent.control));
            format!("{} {rest:?} {:?}", self.socket(e), way.collect::<Vec<_>>())
        });
        format!("{ends:?} {}", self.lost)
    }

    /// The events that can come next.
    fn events(&self) -> Result<Vec<Event>, String> {
        let way = Value::rec([0, 1].map(|e| (ENDS[e], Value::Int(self.way[e].len() as i64))));
        let path = self
            .steps
            .find(
                self.c,
                "path",
                &[("way", way.clone()), ("lost", Value::Int(self.lost))],
            )
            .ok_or_else(|| {
                format!(
                    "the model has no path that carries {way} and has lost {}",
                    self.lost
                )
            })?;
        let mut events = Vec::new();
        for e in 0..2 {
            let End { socket: s, now } = &self.ends[e];
            let expiry = self.expiry(e);
            for lose in [false, true] {
                if lose && !path.bool("loses") {
                    break;
                }
                events.push(Event {
                    kind: Kind::Dispatch,
                    e,
                    lose,
                });
                if expiry.is_some() && path.bool("expires") {
                    events.push(Event {
                        kind: Kind::Timer,
                        e,
                        lose,
                    });
                }
                if !self.way[1 - e].is_empty() {
                    events.push(Event {
                        kind: Kind::Deliver,
                        e,
                        lose,
                    });
                }
            }
            if *now < s.challenge_ack_timer {
                events.push(Event {
                    kind: Kind::Tick,
                    e,
                    lose: false,
                });
            }
            if self.c.set("reads").contains(&Value::str(ENDS[e])) && !s.rx_buffer.is_empty() {
                events.push(Event {
                    kind: Kind::Read,
                    e,
                    lose: false,
                });
            }
        }
        Ok(events)
    }

    /// The socket is dispatched, and sends one segment at the most.
    fn dispatch(&mut self, cx: &mut Context, e: usize) -> Option<Segment> {
        let End { socket, now } = &mut self.ends[e];
        cx.set_now(*now);
        let mut sent = None;
        let result: Result<(), ()> = socket.dispatch(cx, |_, _, (_, repr)| {
            sent = Some(Segment::of(&repr));
            Ok(())
        });
        result.unwrap();
        sent
    }

    /// A segment arrives at a socket, from the address and the port that the
    /// socket has for the remote. Returns the answer, if the socket sends one
    /// at once.
    fn arrive(
        cx: &mut Context,
        socket: &mut Socket,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        let repr = TcpRepr {
            src_port: REMOTE_PORT,
            dst_port: LOCAL_PORT,
            ..*repr
        };
        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(socket.accepts(cx, &ip_repr, &repr));
        socket.process(cx, &ip_repr, &repr)
    }

    /// A segment from the other end arrives.
    fn deliver(&mut self, cx: &mut Context, e: usize, segment: &Segment) -> Option<Segment> {
        let End { socket, now } = &mut self.ends[e];
        cx.set_now(*now);
        let repr = TcpRepr {
            src_port: REMOTE_PORT,
            dst_port: LOCAL_PORT,
            control: segment.control,
            seq_number: segment.seq_number,
            ack_number: Some(segment.ack_number),
            window_len: segment.window_len,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &segment.payload,
        };
        Self::arrive(cx, socket, &repr).map(|(_, reply)| Segment::of(&reply))
    }

    /// An octet that the end `e` sent, read, has taken or holds must be the
    /// one that the stream of the end `of` has at that number.
    fn same(e: usize, what: &str, of: usize, at: i64, data: u8) -> Result<(), String> {
        if data == octet(of, at) {
            return Ok(());
        }
        Err(format!(
            "the octet {at} that {} {what} is {data}, and that of the stream is {}",
            ENDS[e],
            octet(of, at)
        ))
    }

    /// The program reads all that the socket has taken. The octets must be
    /// those of the stream.
    fn read(&mut self, e: usize) -> Result<(), String> {
        let from = Self::number(1 - e, self.ends[e].socket.remote_seq_no);
        let socket = &mut self.ends[e].socket;
        let mut data = vec![0; socket.rx_buffer.len()];
        let mut got = 0;
        while got < data.len() {
            got += socket.recv_slice(&mut data[got..]).unwrap();
        }
        for (at, data) in data.iter().enumerate() {
            Self::same(e, "read", 1 - e, from + at as i64, *data)?;
        }
        Ok(())
    }

    /// The model has the numbers of the octets that a socket has sent, has
    /// taken and holds, and not the octets. Those of the segment that the
    /// socket of an end sent, and those that it has taken and holds, must be
    /// the octets of the stream.
    fn octets(&mut self, e: usize, sent: Option<&Segment>) -> Result<(), String> {
        if let Some(sent) = sent {
            let seq = Self::number(e, sent.seq_number);
            for (at, data) in sent.payload.iter().enumerate() {
                Self::same(e, "sent", e, seq + at as i64, *data)?;
            }
        }
        let read = Self::number(1 - e, self.ends[e].socket.remote_seq_no);
        let socket = &mut self.ends[e].socket;
        let mut taken = vec![0; socket.rx_buffer.len()];
        assert_eq!(socket.rx_buffer.read_allocated(0, &mut taken), taken.len());
        for (at, data) in taken.iter().enumerate() {
            Self::same(e, "has taken", 1 - e, read + at as i64, *data)?;
        }
        let rcv = read + taken.len() as i64;
        let held: Vec<usize> = socket
            .assembler
            .iter_data()
            .flat_map(|(from, to)| from..to)
            .collect();
        for at in held {
            let data = socket.rx_buffer.get_unallocated(at, 1)[0];
            Self::same(e, "holds", 1 - e, rcv + at as i64, data)?;
        }
        Ok(())
    }

    /// The name of a step and the fields that find it, for the text of a
    /// fault.
    fn named(act: &str, when: &[(&str, Value)]) -> String {
        let when: Vec<String> = when
            .iter()
            .map(|(name, value)| format!("{name} = {value}"))
            .collect();
        format!("step \"{act}\" with\n    {}", when.join("\n    "))
    }

    /// Asks the model whether the socket of an end may be as it now is.
    /// `when` is the fields that find the step, and `sent` is what the
    /// socket sent.
    fn allowed(
        &self,
        act: &str,
        e: usize,
        when: &[(&str, Value)],
        sent: Option<&Segment>,
    ) -> Result<(), String> {
        let step = Self::named(act, when);
        let Some(allows) = self.steps.find(self.c, act, when) else {
            return Err(format!("the model has no {step}"));
        };
        let did = Value::rec([
            ("k", self.socket(e)),
            (
                "out",
                Value::Seq(sent.iter().map(|sent| self.segment(e, sent)).collect()),
            ),
        ]);
        if allows.set("outs").contains(&did) {
            return Ok(());
        }
        let outs: Vec<String> = allows
            .set("outs")
            .iter()
            .map(|out| format!("{out}"))
            .collect();
        Err(format!(
            "at the {step}\n  the code did\n    {did}\n  and the model allows\n    {}",
            outs.join("\n    ")
        ))
    }

    /// An event happens, and nothing is asked of the model. Returns what
    /// the socket sent, and the segment that arrived. It fails when a
    /// program reads an octet that is not of the stream.
    fn happen(
        &mut self,
        cx: &mut Context,
        event: Event,
    ) -> Result<(Option<Segment>, Option<Segment>), String> {
        let e = event.e;
        Ok(match event.kind {
            Kind::Dispatch => (self.dispatch(cx, e), None),
            Kind::Timer => {
                // The clock goes to the time of the timer. The second after
                // a challenge ACK ends at a time of its own in the model, so
                // its end goes on with the clock.
                let expiry = self.expiry(e).expect("a timer");
                let End { socket, now } = &mut self.ends[e];
                socket.challenge_ack_timer += expiry - *now;
                *now = expiry;
                (self.dispatch(cx, e), None)
            }
            Kind::Deliver => {
                let segment = self.way[1 - e].pop_front().expect("a segment");
                (self.deliver(cx, e, &segment), Some(segment))
            }
            Kind::Tick => {
                self.ends[e].socket.challenge_ack_timer = self.ends[e].now;
                (None, None)
            }
            Kind::Read => {
                self.read(e)?;
                (None, None)
            }
        })
    }

    /// The path carries what a socket sent, or loses it.
    fn carry(&mut self, event: Event, sent: Option<Segment>) {
        match sent {
            None => (),
            Some(_) if event.lose => self.lost += 1,
            Some(sent) => self.way[event.e].push_back(sent),
        }
    }

    /// An event happens, and the model must allow what the socket does. The
    /// answer is false when the event says that the path loses a segment and
    /// the socket sends none, for the path then has nothing to lose.
    /// Otherwise the answer is true.
    fn step(&mut self, cx: &mut Context, event: Event) -> Result<bool, String> {
        let e = event.e;
        let mut when = vec![("k", self.socket(e))];
        if self.steps.ends {
            when.insert(0, ("e", Value::str(ENDS[e])));
        }
        let act = match event.kind {
            Kind::Dispatch => "dispatch",
            Kind::Timer => "timer",
            Kind::Deliver => "deliver",
            Kind::Tick => "tick",
            Kind::Read => "read",
        };
        let (sent, arrived) = self
            .happen(cx, event)
            .map_err(|why| format!("at the {}\n  {why}", Self::named(act, &when)))?;
        if let Some(arrived) = &arrived {
            when.push(("g", self.segment(1 - e, arrived)));
        }
        self.allowed(act, e, &when, sent.as_ref())?;
        self.octets(e, sent.as_ref())
            .map_err(|why| format!("at the {}\n  {why}", Self::named(act, &when)))?;
        // The clock of an end goes on only when the test has a timer expire.
        // So a timer that is due now was left as it was, or was set to no
        // later time.
        if self.expiry(e).is_some_and(|at| at <= self.ends[e].now) {
            return Err(format!(
                "at the {}\n  the timer of {} is due afterwards",
                Self::named(act, &when),
                ENDS[e]
            ));
        }
        let came = sent.is_some() || !event.lose;
        self.carry(event, sent);
        Ok(came)
    }
}

/// The socket of each end in the model when the handshake is over.
fn new<'a>(steps: &'a Steps, c: &Value) -> [&'a Value; 2] {
    [0, 1].map(|e| {
        let new = steps.find(c, "new", &[("e", Value::str(ENDS[e]))]);
        new.unwrap_or_else(|| panic!("no new socket of {} in {c}", ENDS[e]))
            .field("k")
    })
}

/// Makes a socket for each step of a configuration, and has the event of
/// the step happen to it. It then dispatches the socket once more where the
/// file has a step for the socket afterwards. Returns the count of the
/// steps. A fast retransmission comes with the third duplicate ACK, and the
/// model lets any duplicate ACK be the third. So a segment arrives at a
/// socket three times where the model says that no fast retransmission has
/// come: the socket has then counted no duplicate ACK, one, or two.
fn each(steps: &Steps, c: &Value, cx: &mut Context) -> usize {
    let new = new(steps, c);
    let mut whens: Vec<(usize, &Value)> = steps
        .found
        .iter()
        .filter(|(when, _)| when.field("c") == c)
        .map(|(when, (line, _))| (*line, when))
        .collect();
    whens.sort();
    let mut count = 0;
    for (_, when) in whens {
        let kind = match when.text("act") {
            "dispatch" => Kind::Dispatch,
            "timer" => Kind::Timer,
            "tick" => Kind::Tick,
            "read" => Kind::Read,
            "deliver" => Kind::Deliver,
            "new" | "path" => continue,
            act => panic!("the test has no event for the step {act}"),
        };
        let k = when.field("k");
        let e = match when.names().contains("e") {
            true => ENDS.iter().position(|end| *end == when.text("e")).unwrap(),
            false => 0,
        };
        let mut fields = vec![("k", k.clone())];
        if steps.ends {
            fields.insert(0, ("e", Value::str(ENDS[e])));
        }
        if kind == Kind::Deliver {
            fields.push(("g", when.field("g").clone()));
        }
        // The model says of the duplicate ACKs that a socket has had only
        // whether they are three. A segment arrives at a socket of each
        // smaller count.
        let counts: &[u8] = match (k.bool("dup"), kind) {
            (true, _) => &[3],
            (false, Kind::Deliver) => &[0, 1, 2],
            (false, _) => &[0],
        };
        for &dups in counts {
            let mut world = World::made(steps, c, new, e, k, dups);
            assert_eq!(world.socket(e), *k, "the socket that was made");
            if kind == Kind::Deliver {
                let segment = world.arriving(1 - e, when.field("g"));
                world.way[1 - e].push_back(segment);
            }
            let differs = |then: &str, why: String| -> ! {
                panic!(
                    "the code and the model differ in the configuration\n    {c}\n  \
                     at a socket that was made for a step, with {dups} duplicate ACKs counted{then}\n  {why}"
                )
            };
            let mut event = Event {
                kind,
                e,
                lose: false,
            };
            if let Err(why) = world.step(cx, event) {
                differs("", why);
            }
            // The step can leave a value in a socket field that the model does
            // not name. That value shows when the socket is dispatched next.
            // The file has a timer step also where the path lets no timer
            // expire, and the model can then have no step for the socket
            // afterwards.
            let mut after = vec![("k", world.socket(e))];
            if steps.ends {
                after.insert(0, ("e", Value::str(ENDS[e])));
            }
            if steps.find(c, "dispatch", &after).is_some() {
                event.kind = Kind::Dispatch;
                if let Err(why) = world.step(cx, event) {
                    let made = World::named(when.text("act"), &fields);
                    differs(&format!(", when it is dispatched after the {made}"), why);
                }
            }
        }
        count += 1;
    }
    count
}

/// Tries each event from each state that the new sockets come to, and
/// returns the count of the states that it found. Those are the states
/// that `state` tells apart. They have more of a socket than the model has,
/// so the count can be more than the count of TLC. A socket cannot be
/// copied, so the events that lead to a state happen again for each event
/// that is tried from it.
fn explore(steps: &Steps, c: &Value, cx: &mut Context) -> usize {
    let new = new(steps, c);
    let first = World::new(steps, c, new, cx);
    for e in 0..2 {
        assert_eq!(first.socket(e), *new[e], "the new socket of {}", ENDS[e]);
    }
    // Each state has the state before it and the event that led from
    // there. The first state has none.
    let mut states: Vec<Option<(usize, Event)>> = vec![None];
    let mut seen = HashSet::from([first.state()]);
    let mut at = 0;
    while at < states.len() {
        let mut events = Vec::new();
        let mut state = at;
        while let Some((before, event)) = states[state] {
            events.push(event);
            state = before;
        }
        events.reverse();
        let again = |cx: &mut Context| {
            let mut world = World::new(steps, c, new, cx);
            for event in &events {
                let (sent, _) = world.happen(cx, *event).expect("an event that passed");
                world.carry(*event, sent);
            }
            world
        };
        let differs = |event: Option<Event>, why: String| -> ! {
            let mut text = format!(
                "the code and the model differ in the configuration\n    {c}\n  after the events\n"
            );
            for event in events.iter().chain(&event) {
                text += &format!("    {event}\n");
            }
            panic!("{text}  {why}")
        };
        let next = again(cx).events().unwrap_or_else(|why| differs(None, why));
        for event in next {
            let mut world = again(cx);
            match world.step(cx, event) {
                Err(why) => differs(Some(event), why),
                Ok(false) => (),
                Ok(true) => {
                    if seen.insert(world.state()) {
                        states.push(Some((at, event)));
                    }
                }
            }
        }
        at += 1;
    }
    states.len()
}

#[test]
fn reads_what_tlc_prints() {
    let line = r#"[k |-> [una |-> 0, held |-> {1, 3}, timer |-> "idle", hush |-> FALSE], out |-> <<[seq |-> 12]>>, none |-> {}]"#;
    let value = Text { rest: line }.value();
    assert_eq!(value.field("k").int("una"), 0);
    assert_eq!(value.field("k").set("held").len(), 2);
    assert_eq!(value.field("k").text("timer"), "idle");
    assert!(!value.field("k").bool("hush"));
    assert_eq!(
        *value.field("out"),
        Value::Seq(vec![Value::rec([("seq", Value::Int(12))])])
    );
    // A value is printed with its fields in the order of their names.
    let printed = format!("{value}");
    assert_eq!(Text { rest: &printed }.value(), value);
    assert!(printed.starts_with(
        r#"[k |-> [held |-> {1, 3}, hush |-> FALSE, timer |-> "idle", una |-> 0], none |-> {}"#
    ));
    // The reader keeps the names of the fields that a socket and a segment
    // have, and a record can be cut to them.
    let steps = Steps::read(concat!(
        r#"[c |-> [data |-> 1], act |-> "new", e |-> "a", k |-> [una |-> 0, timer |-> "idle"]]"#,
        "\n",
        r#"[c |-> [data |-> 1], act |-> "deliver", k |-> [una |-> 0, timer |-> "idle"], "#,
        r#"g |-> [seq |-> 0], outs |-> {}]"#,
    ));
    assert_eq!(steps.segment, Some(BTreeSet::from(["seq".into()])));
    let cut = value.field("k").clone().only(&steps.socket);
    assert_eq!(format!("{cut}"), r#"[timer |-> "idle", una |-> 0]"#);
}

/// Needs the steps of the model. Run it with the variable set to the whole
/// path of the file, and with `--ignored`. Its last line says that it held
/// the sockets to that file, for a task that must know that it did.
#[test]
#[ignore = "needs the file that TCP_MODEL_STEPS names"]
fn does_only_what_the_model_allows() {
    let file =
        std::env::var_os("TCP_MODEL_STEPS").expect("TCP_MODEL_STEPS names the file of the steps");
    let file = std::path::Path::new(&file).display();
    let text = std::fs::read_to_string(file.to_string()).unwrap_or_else(|e| panic!("{file}: {e}"));
    let steps = Steps::read(&text);
    let (iface, _, _) = crate::tests::setup(crate::phy::Medium::Ip);
    let mut cx = iface.inner;
    let configurations = steps.configurations();
    assert!(!configurations.is_empty(), "the file has no step");
    for c in &configurations {
        let states = explore(&steps, c, &mut cx);
        println!(
            "{c}\n  the search with two sockets came to {states} states, and to these of the steps: {}",
            steps.met(c)
        );
        if World::shaken(&steps, c, new(&steps, c), &mut cx).is_some() {
            println!("  the two sockets began with a handshake");
        }
        let made = each(&steps, c, &mut cx);
        println!("  a socket was made for each of {made} steps");
    }
    println!("{} lines, held to {file}", steps.lines.len());
}
