//! Holds the sockets of the code to the steps of a model.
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
//! The test has two parts. The first joins the two ends by a path, as the
//! model does: two sockets, or a socket and an end that is any TCP. Where a
//! socket of the code can have the sizes of the ends, the sockets begin
//! with a handshake on that path. They must then be the sockets of the
//! model when the handshake is over. Elsewhere the test makes them in that
//! state. From each state that it brings them to, it tries each event that
//! the path allows. The file has a step for a timer, for the end of the
//! second after a challenge ACK and for a timeout also where the path lets
//! none of them come. The test has each happen there too, once for each
//! socket that the search tells apart, and does not go on from what it
//! leads to. So it is of the states that the ends bring each other to.
//! Those are fewer than the states of the model, which allows a socket more
//! than the code does. The second part takes each step of the file, makes a
//! socket that is in the state of the step, and has the event of the step
//! happen to it. Where the model has a step for the socket afterwards, the
//! test then dispatches it once more, which shows what the event left in it
//! that the model does not name. So the second part is of each state that
//! the model reaches, but the socket was made by hand: what the model does
//! not say of a socket is as it is in a new one, but for the place where a
//! buffer begins in its storage.
//!
//! The model leaves free some choices that the code makes. It has no
//! congestion window, so a socket may send fewer octets than the window of
//! its remote has room for. It says of the duplicate ACKs that a socket has
//! had only whether they are three. So in each part a socket sends with no
//! cap on its congestion window, and with each cap that leaves room for
//! fewer octets. The first part searches twice. In one search its sockets
//! have no congestion controller, so that the caps give them each window
//! that one could. In the other they have Cubic, as the sockets of the
//! library do, and the caps narrow its window, so that a window that Cubic
//! leaves too narrow for a step of the file fails the test. The sockets of
//! the second part have Cubic too. Its window begins wider than the octets
//! that a socket of the file has in flight and may send. A segment that has
//! no data and is no reset arrives also as the third duplicate ACK, with a
//! FIN or without. In the second part, the transmit buffer of a socket that
//! sends begins at each place in its storage, since a segment ends where
//! the storage does. So the second part goes both ways: each outcome that
//! the model allows at a step must be one that a socket made for the step
//! comes to.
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
//!   segment. Where the file has them, `swapped` is the count of segments
//!   that the path carried past an older one, and `swaps` says that it may
//!   carry one more. Any segment on its way may then arrive, and otherwise
//!   only the oldest. Where the file has `silent`, the ends whose timeout
//!   may expire, the path has `gone` too, the ends whose connection has
//!   ended.
//! - `dispatch`, `timer`, `tick`, `read`, `close`, `abort`, `reset` and
//!   `timeout` have `e`, `k` and `outs`. An element of `outs` is the socket
//!   afterwards and the segments that it sent. A tick is the end of the
//!   second in which a socket sends no other challenge ACK. A read is the
//!   program of an end in `c.reads`, which reads all that the socket has
//!   for it. A close is the program of an end that closes its stream. An
//!   abort is the program of an end in `c.aborts`, which aborts the
//!   connection. A reset is the program of such an end too, which aborts
//!   the connection with `abort_with_resets`, as the library does at the
//!   close of its tunnel. The socket then sends each reset twice, and waits
//!   between two of them: its timer is then `gap`, and `rsts` is the
//!   numbers of the resets that it has yet to send, in order. The program
//!   has the first reset leave at once, or wait as long as a gap, and the
//!   test tries both. A timeout is
//!   that of the socket of an end in `c.timeouts`. It expires where the
//!   path says that a timer may expire and that the end is silent, and the
//!   clock of the socket then goes on to the end of the timeout.
//! - `deliver` has `e`, `k`, `g`, the segment that arrives, and `outs`.
//!
//! A step that has no `e` is of either end. The test makes the socket of
//! such a step at end "a".
//!
//! An end that `c.sockets` does not name is any TCP, and has no socket. It
//! sends any segment at any time, so the file has a `deliver` step for each
//! segment that it may send to the socket in a state. The first part has
//! it send each of them, and it takes each segment of the socket at once.
//! Where `c` has no `sockets`, each end has a socket.
//!
//! The test gives a socket and a segment with the fields that those of the
//! file have, and with no other. So it can learn to give a field before a
//! model has it. To make a socket, it reads each field that it knows from a
//! socket of the file. A socket that has no field `state` is in the state
//! ESTABLISHED, and a segment that has no field `fin` has no FIN.
//!
//! A sequence number of the model counts the octets of a stream from 0,
//! and then the FIN. The model has no clock. A timer expires, and the
//! second after a challenge ACK ends, when the path says that a timer may
//! expire. The socket of an end in `c.keeps` has a keep-alive, which its
//! timer sends where the socket waits for nothing else. Where a socket of
//! the file can be gone, the timer of TIME-WAIT ends the connection, and
//! it expires where the file has a `timer` step for the socket. Elsewhere
//! it never expires. The second part has no path: the file has a `timer`
//! step wherever a timer runs, and the timer of a made socket expires for
//! each.
//!
//! A socket whose connection has ended is the record `[state |-> "gone"]`
//! in the file, and the test makes it as a socket that is reset. The
//! interface answers a segment for it with a reset, which has no ACK. The
//! model gives such a reset the ACK -1.

use super::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::string::String;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

    /// Whether a record has a field of that name.
    fn has(&self, name: &str) -> bool {
        match self {
            Value::Rec(fields) => fields.contains_key(name),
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
            // The ACK of a reset that has none is -1.
            let sign = if self.eat("-") { -1 } else { 1 };
            let digits = self.run(|c| !c.is_ascii_digit());
            Value::Int(sign * digits.parse::<i64>().expect("a number"))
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
    met: Mutex<HashSet<usize>>,
    /// The names of the fields that a socket of the file has, and those of
    /// a segment. The test gives a socket and a segment with those fields
    /// alone.
    socket: BTreeSet<String>,
    segment: Option<BTreeSet<String>>,
    /// Whether the steps of a socket name its end.
    ends: bool,
    /// This is true where the path counts the segments that it carried
    /// past an older one.
    swapped: bool,
    /// Whether a socket of the file can be gone: its connection has ended,
    /// and it has no remote. The interface then answers a segment for it
    /// with a reset.
    gone: bool,
    /// This is true where the path says which ends are gone, and at which
    /// end a timeout may expire.
    silent: bool,
    /// The segments of each `deliver` step, by the fields that find the
    /// step but `g`.
    arriving: HashMap<Value, Vec<Value>>,
}

impl Steps {
    fn read(file: &str) -> Steps {
        let mut steps = Steps {
            found: HashMap::new(),
            lines: Vec::new(),
            met: Mutex::new(HashSet::new()),
            socket: BTreeSet::new(),
            segment: None,
            ends: false,
            swapped: false,
            gone: false,
            silent: false,
            arriving: HashMap::new(),
        };
        for (at, line) in file.lines().enumerate() {
            steps.gone |= line.contains(r#"state |-> "gone""#);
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
                    let (when, allows) = step.part(&["outs"]);
                    let (key, g) = when.clone().part(&["g"]);
                    let g = g.field("g").clone();
                    steps.arriving.entry(key).or_default().push(g);
                    (when, allows)
                }
                "path" => {
                    let names = step.names();
                    steps.swapped |= names.contains("swapped");
                    steps.silent |= names.contains("silent");
                    let allows = ["expires", "loses", "swaps", "silent"];
                    let allows: Vec<&str> = allows
                        .into_iter()
                        .filter(|name| names.contains(*name))
                        .collect();
                    step.part(&allows)
                }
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

    fn key(c: &Value, act: &str, when: &[(&str, Value)]) -> Value {
        let mut key = BTreeMap::from([("c".into(), c.clone()), ("act".into(), Value::str(act))]);
        key.extend(
            when.iter()
                .map(|(name, value)| ((*name).into(), value.clone())),
        );
        Value::Rec(key)
    }

    fn find(&self, c: &Value, act: &str, when: &[(&str, Value)]) -> Option<&Value> {
        let (line, allows) = self.found.get(&Self::key(c, act, when))?;
        self.met.lock().unwrap().insert(*line);
        Some(allows)
    }

    /// The segments that may arrive at a socket, where `when` finds the
    /// socket.
    fn arriving(&self, c: &Value, when: &[(&str, Value)]) -> &[Value] {
        let all = self.arriving.get(&Self::key(c, "deliver", when));
        all.map_or(&[], |all| all)
    }

    /// Of the steps of a configuration, how many the test asked for, and
    /// how many there are.
    fn counts(&self, c: &Value) -> [usize; 2] {
        let met = self.met.lock().unwrap();
        let of = self.lines.iter().enumerate().filter(|(_, (of, _))| of == c);
        of.fold([0, 0], |[n, all], (at, _)| {
            [n + usize::from(met.contains(&at)), all + 1]
        })
    }

    /// Of the steps of a configuration, how many the test asked for, by
    /// the name of the step.
    fn met(&self, c: &Value) -> String {
        let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (at, (of, act)) in self.lines.iter().enumerate() {
            if of == c {
                let (met, all) = counts.entry(act).or_default();
                *met += usize::from(self.met.lock().unwrap().contains(&at));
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

/// The first sequence numbers of the streams of the two ends. The searches
/// of a configuration have the pair of its place in the file, in turn, and
/// the second part has each pair. Under test, the code gives the same
/// number to each socket that it makes. So the test gives each end of a
/// handshake a number of its own, and a socket that mixes up the two
/// streams then fails. The first pair is that of the other tests of the
/// copy. In the others, the octet after the first is numbered 2^31 at one
/// end, where the number changes its sign, and 2^32, which is 0, at the
/// other.
const FIRSTS: [[TcpSeqNumber; 2]; 3] = [
    [
        TcpSeqNumber(LOCAL_SEQ.0 + 1),
        TcpSeqNumber(REMOTE_SEQ.0 + 1),
    ],
    [TcpSeqNumber(i32::MAX), TcpSeqNumber(-1)],
    [TcpSeqNumber(-1), TcpSeqNumber(i32::MAX)],
];

/// The size `name` of the configuration `c` at the end `e`.
fn size(c: &Value, name: &str, e: usize) -> i64 {
    match c.field(name) {
        Value::Int(n) => *n,
        sizes => sizes.int(ENDS[e]),
    }
}

/// Whether the end `e` of the configuration `c` has a socket. An end that
/// has none is any TCP.
fn has_socket(c: &Value, e: usize) -> bool {
    !c.names().contains("sockets") || c.set("sockets").contains(&Value::str(ENDS[e]))
}

/// Whether the socket of the end `e` asks a quiet remote to answer, as
/// `set_keep_alive` has it do.
fn keeps_alive(c: &Value, e: usize) -> bool {
    c.names().contains("keeps") && c.set("keeps").contains(&Value::str(ENDS[e]))
}

/// A socket of an end that keeps alive asks its remote to answer after it
/// has sent nothing for this long, as a socket of the library does.
const KEEP_ALIVE: Duration = Duration::from_secs(75);

/// The retransmission timer of a socket waits this long at the least, as
/// that of a socket of the library does. A new socket waits a second.
const MIN_RTO: Duration = Duration::from_millis(200);

/// A socket that resets its connection at the close of the library's tunnel
/// sends each of its resets this many times, and waits this long between two
/// of them, as the library has it do.
const RESET_COPIES: u8 = 2;
const RESET_GAP: Duration = Duration::from_millis(10);

/// Whether the socket of the end `e` has a timeout.
fn times_out(c: &Value, e: usize) -> bool {
    c.names().contains("timeouts") && c.set("timeouts").contains(&Value::str(ENDS[e]))
}

/// A socket of the library ends its connection when it has heard nothing
/// from the remote for this long, and so does a socket of the test that
/// has a timeout. The model takes a timeout to be longer than a remote is
/// quiet while the connection lasts. The clock of a socket goes on when a
/// timer of it expires, so its timers must not have it go that far before
/// it hears from the remote.
const TIMEOUT: Duration = Duration::from_secs(300);

/// The model names each state that a socket can be in, as this table does.
const STATES: [(&str, State); 8] = [
    ("established", State::Established),
    ("close-wait", State::CloseWait),
    ("fin-wait-1", State::FinWait1),
    ("fin-wait-2", State::FinWait2),
    ("closing", State::Closing),
    ("last-ack", State::LastAck),
    ("time-wait", State::TimeWait),
    ("closed", State::Closed),
];

/// The state that the model names `name`.
fn state_named(name: &str) -> State {
    let found = STATES.iter().find(|(named, _)| *named == name);
    found
        .unwrap_or_else(|| panic!("the test knows no state {name}"))
        .1
}

/// The name that the model has for a state.
fn name_of(state: State) -> &'static str {
    let found = STATES.iter().find(|(_, of)| *of == state);
    found
        .unwrap_or_else(|| panic!("the model has no state {state}"))
        .0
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
    ack_number: Option<TcpSeqNumber>,
    window_len: u16,
    payload: Vec<u8>,
}

impl Segment {
    fn of(repr: &TcpRepr) -> Segment {
        assert!(
            matches!(
                repr.control,
                TcpControl::None | TcpControl::Psh | TcpControl::Fin | TcpControl::Rst
            ) && (repr.ack_number.is_some() || repr.control == TcpControl::Rst)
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
            ack_number: repr.ack_number,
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
    Close,
    Abort,
    Reset,
    ResetLater,
    Timeout,
}

impl Kind {
    /// The name of the step of the event.
    fn act(self) -> &'static str {
        match self {
            Kind::Dispatch => "dispatch",
            Kind::Timer => "timer",
            Kind::Deliver => "deliver",
            Kind::Tick => "tick",
            Kind::Read => "read",
            Kind::Close => "close",
            Kind::Abort => "abort",
            Kind::Reset | Kind::ResetLater => "reset",
            Kind::Timeout => "timeout",
        }
    }
}

/// An event at an end. `lose` says that the path loses the segment that
/// the socket then sends. `g` is the segment that arrives, where the event
/// gives it. Otherwise the segment that arrives is the oldest on the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Event<'a> {
    kind: Kind,
    e: usize,
    lose: bool,
    g: Option<&'a Value>,
    /// The place on the path of the segment that arrives, where the event
    /// gives none. The oldest is at 0.
    at: usize,
    /// The size of the congestion window at the most, as the socket sends.
    cap: Option<usize>,
    /// The segment that arrives is the third duplicate ACK, if it is one.
    third: bool,
}

impl fmt::Display for Event<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let g = match (self.g, self.at) {
            (Some(g), _) => format!(" of {g}"),
            (None, 0) => String::new(),
            (None, at) => format!(" of the segment {at} after the oldest"),
        };
        let lost = if self.lose {
            ", and the path loses the segment"
        } else {
            ""
        };
        let cap = match self.cap {
            Some(cap) => format!(", with a congestion window of {cap} at the most"),
            None => String::new(),
        };
        let third = if self.third {
            ", as the third duplicate ACK"
        } else {
            ""
        };
        write!(
            f,
            "{:?} at {}{g}{cap}{third}{lost}",
            self.kind, ENDS[self.e]
        )
    }
}

/// The caps on the congestion window that the test gives a socket as it
/// is dispatched, and as its timer expires. None is no cap.
struct Caps {
    dispatch: Vec<Option<usize>>,
    timer: Vec<Option<usize>>,
}

/// The two ends, and the path between them.
struct World<'a> {
    steps: &'a Steps,
    c: &'a Value,
    /// The count of bits by which each end scales the window that it tells
    /// of.
    shifts: [u8; 2],
    /// The socket of each end in the model when the handshake is over, and
    /// the socket of the code at each end. An end that is any TCP has
    /// neither.
    new: [Option<&'a Value>; 2],
    ends: [Option<End>; 2],
    /// The segments on their way from each end, the oldest first.
    way: [VecDeque<Segment>; 2],
    lost: i64,
    /// The count of segments that the path carried past an older one.
    swapped: i64,
    /// The first sequence number of the stream of each end.
    first: [TcpSeqNumber; 2],
}

impl<'a> World<'a> {
    /// This turns the code's sequence number of an octet in the stream of
    /// the end `e` into the model's number for that octet.
    fn number(&self, e: usize, at: TcpSeqNumber) -> i64 {
        i64::from(at.0.wrapping_sub(self.first[e].0))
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

    /// Puts octets into an empty buffer. The buffer begins `at` octets into its
    /// storage, so that what it holds can go around the end of the storage.
    fn fill(buffer: &mut SocketBuffer<'static>, data: &[u8], at: usize) {
        if buffer.capacity() > 0 {
            buffer.enqueue_unallocated(at);
            buffer.dequeue_allocated(at);
        }
        assert_eq!(buffer.write_unallocated(0, data), data.len());
        buffer.enqueue_unallocated(data.len());
    }

    /// A socket of an end that is in the state `k` of the model. `edge` says
    /// that the socket remembers an edge of its window, and `dups` is the count
    /// of duplicate ACKs that it has had. The model says only whether they are
    /// three. The transmit buffer begins `ring` octets into its storage, and
    /// the receive buffer one octet. Most configurations have sizes that no
    /// handshake gives: the scale of a window comes from the size of the
    /// buffer, and the least MSS is more than they have. So the fields are set
    /// here. What the model does not say of a socket is as it is in a new one:
    /// the congestion window and the estimate of the round-trip time. Only the
    /// buffers differ, as `fill` says.
    fn end(
        c: &Value,
        e: usize,
        k: &Value,
        edge: bool,
        dups: u8,
        ring: usize,
        first: [TcpSeqNumber; 2],
    ) -> End {
        let shift = Self::shift(c, e);
        let (own, other) = (first[e], first[1 - e]);
        let now = Instant::ZERO;
        let rx_buffer = SocketBuffer::new(vec![0; size(c, "room", e) as usize]);
        let tx_buffer = SocketBuffer::new(vec![0; size(c, "data", e) as usize]);
        let mut s = Socket::new(rx_buffer, tx_buffer);
        s.set_ack_delay(None);
        s.set_nagle_enabled(false);
        s.keep_alive = keeps_alive(c, e).then_some(KEEP_ALIVE);
        s.timeout = times_out(c, e).then_some(TIMEOUT);
        s.set_min_rto(MIN_RTO);
        s.state = match k.has("state") {
            true => state_named(k.text("state")),
            false => State::Established,
        };
        // A socket that was aborted keeps its remote until it has sent its
        // reset. It has taken the FIN of the remote if it has a number for it.
        s.tuple = Some(TUPLE);
        s.rx_fin_received = k.int("rcv") > size(c, "data", 1 - e);
        let fin = i64::from(s.rx_fin_received);
        s.local_seq_no = own + k.int("una") as usize;
        s.remote_last_seq = own + k.int("nxt") as usize;
        s.remote_max_seq = own + k.int("max") as usize;
        s.local_rx_last_ack = Some(s.local_seq_no);
        s.local_rx_dup_acks = dups;
        // The number that the socket has for the octets of the remote that
        // it has not read counts the FIN, which comes after them.
        s.remote_seq_no = other + (k.int("read") + fin) as usize;
        s.remote_last_ts = Some(now);
        s.remote_mss = size(c, "mss", e) as usize;
        s.congestion_controller.inner_mut().set_mss(s.remote_mss);
        s.remote_win_scale = Some(Self::shift(c, 1 - e));
        s.remote_win_len = k.int("win") as usize;
        if k.has("widest") {
            s.remote_win_max = k.int("widest") as usize;
        }
        s.remote_win_shift = shift;
        // The transmit buffer has the octets that are not acknowledged.
        let data: Vec<u8> = (k.int("una")..size(c, "data", e))
            .map(|at| octet(e, at))
            .collect();
        Self::fill(&mut s.tx_buffer, &data, ring);
        // The receive buffer has the octets that the program has not read,
        // and beyond them the octets that came out of order.
        let (read, rcv) = (k.int("read"), k.int("rcv"));
        let taken: Vec<u8> = (read..rcv - fin).map(|at| octet(1 - e, at)).collect();
        Self::fill(&mut s.rx_buffer, &taken, 1);
        for held in k.set("held") {
            let Value::Int(held) = held else {
                panic!("{held} is no number of an octet")
            };
            let at = (held - (rcv - fin)) as usize;
            assert_eq!(s.rx_buffer.write_unallocated(at, &[octet(1 - e, *held)]), 1);
            s.assembler.add(at, 1).unwrap();
        }
        // The last segment that was neither a probe nor a keep-alive
        // acknowledged the octets before `ack`, and told of a window that ends
        // at `told`. A socket that owes an ACK has taken octets since. The
        // model does not say how many, and the code asks only whether it has.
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
            "idle" => Timer::Idle {
                keep_alive_at: s.keep_alive.map(|wait| now + wait),
            },
            "rto" => Timer::Retransmit {
                expires_at: now + wait,
            },
            "fast" => Timer::FastRetransmit,
            "probe" => Timer::ZeroWindowProbe {
                expires_at: now + wait,
                delay: wait,
            },
            "close" => Timer::Close {
                expires_at: now + CLOSE_DELAY,
            },
            // The socket waits to send its next reset, and no other timer
            // counts in CLOSED.
            "gap" => {
                s.reset_at = Some(now + RESET_GAP);
                Timer::Idle {
                    keep_alive_at: None,
                }
            }
            timer => panic!("the test knows no timer {timer}"),
        };
        // The resets that the socket has yet to send take turns between at
        // most two numbers, and the last of them is the second.
        if k.has("rsts") {
            let Value::Seq(rsts) = k.field("rsts") else {
                panic!("rsts is no sequence in {k}")
            };
            let rsts: Vec<TcpSeqNumber> = rsts
                .iter()
                .map(|seq| match seq {
                    Value::Int(seq) => own + *seq as usize,
                    _ => panic!("{seq} is no number of a reset"),
                })
                .collect();
            let left = rsts.len();
            s.resets_left = left as u8;
            s.reset_gap = RESET_GAP;
            s.reset_numbers = if rsts.iter().any(|seq| *seq != rsts[0]) {
                2
            } else {
                1
            };
            for (at, seq) in rsts.iter().enumerate() {
                s.reset_seqs[(left - at) % usize::from(s.reset_numbers)] = *seq;
            }
        }
        if k.bool("hush") {
            s.challenge_ack_timer = now + Duration::from_secs(1);
        }
        End { socket: s, now }
    }

    fn of(
        steps: &'a Steps,
        c: &'a Value,
        new: [Option<&'a Value>; 2],
        ends: [Option<End>; 2],
        first: [TcpSeqNumber; 2],
    ) -> World<'a> {
        World {
            steps,
            c,
            shifts: [0, 1].map(|e| Self::shift(c, e)),
            new,
            ends,
            way: [VecDeque::new(), VecDeque::new()],
            lost: 0,
            swapped: 0,
            first,
        }
    }

    /// The sockets when the handshake is over. A handshake makes them where
    /// it can, and the test makes them elsewhere, by what the model says of
    /// them. The end that took the connection has then sent its SYN-ACK
    /// alone, and a socket remembers no edge of a window for a SYN. The
    /// sockets have the congestion controller of a new socket where
    /// `controlled` says so, which is Cubic in the library, and else none.
    /// The window of a socket that has none changes only what
    /// `cwnd_remaining` gives, and the caps give each.
    fn new(
        steps: &'a Steps,
        c: &'a Value,
        new: [Option<&'a Value>; 2],
        first: [TcpSeqNumber; 2],
        controlled: bool,
        cx: &mut Context,
    ) -> World<'a> {
        let mut world = Self::shaken(steps, c, new, first, cx).unwrap_or_else(|| {
            let ends = [0, 1].map(|e| new[e].map(|k| Self::end(c, e, k, e == 0, 0, 1, first)));
            Self::of(steps, c, new, ends, first)
        });
        for end in world.ends.iter_mut().flatten().filter(|_| !controlled) {
            end.socket.set_congestion_control(CongestionControl::None);
        }
        world
    }

    /// Two sockets that a handshake on the path joins, each with the octets
    /// of its end. A socket of the code takes the unit of its window from the
    /// size of its buffer, and takes no MSS below `MIN_REMOTE_MSS`. So the
    /// answer is none where the sizes of the configuration differ from what
    /// a handshake can give. The path sets the MSS of a SYN to that of the
    /// configuration, as a router that clamps the MSS does, and takes out the
    /// offer of selective ACKs, as the library does. An end that is any TCP
    /// has a socket for the handshake alone.
    fn shaken(
        steps: &'a Steps,
        c: &'a Value,
        new: [Option<&'a Value>; 2],
        first: [TcpSeqNumber; 2],
        cx: &mut Context,
    ) -> Option<World<'a>> {
        let mut sockets = [0, 1].map(|e| {
            let rx_buffer = SocketBuffer::new(vec![0; size(c, "room", e) as usize]);
            let tx_buffer = SocketBuffer::new(vec![0; size(c, "data", e) as usize]);
            let mut s = Socket::new(rx_buffer, tx_buffer);
            s.set_ack_delay(None);
            s.set_nagle_enabled(false);
            s.set_keep_alive(keeps_alive(c, e).then_some(KEEP_ALIVE));
            s.set_timeout(times_out(c, e).then_some(TIMEOUT));
            s.set_min_rto(MIN_RTO);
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
        Self::begin(&mut sockets[0], first[0] - 1);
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
            answer = Self::arrive(cx, &mut sockets[1 - e], &sent, false).map(|(_, repr)| repr);
            // The SYN has come to "b", which has chosen the number of its
            // SYN-ACK and has not sent it yet.
            if e == 0 && sent.control == TcpControl::Syn {
                Self::begin(&mut sockets[1], first[1] - 1);
            }
        }
        assert!(answer.is_none(), "an answer to the ACK of the SYN-ACK");
        for e in 0..2 {
            assert_eq!(sockets[e].state, State::Established);
            let data: Vec<u8> = (0..size(c, "data", e)).map(|at| octet(e, at)).collect();
            assert_eq!(sockets[e].send_slice(&data), Ok(data.len()));
        }
        let begun = sockets.each_ref().map(|s| s.local_seq_no);
        assert_eq!(begun, first, "the first numbers of the handshake");
        let mut ends = sockets.map(|socket| {
            Some(End {
                socket,
                now: Instant::ZERO,
            })
        });
        for (e, end) in ends.iter_mut().enumerate() {
            if !has_socket(c, e) {
                *end = None;
            }
        }
        Some(Self::of(steps, c, new, ends, first))
    }

    /// The end `e` has a socket that is in the state `k`, and the other end
    /// has a new one if it has a socket.
    #[allow(clippy::too_many_arguments)]
    fn made(
        steps: &'a Steps,
        c: &'a Value,
        new: [Option<&'a Value>; 2],
        first: [TcpSeqNumber; 2],
        e: usize,
        k: &Value,
        dups: u8,
        ring: usize,
    ) -> World<'a> {
        // A socket whose connection has ended is a new one that is reset.
        let gone = k.has("state") && k.text("state") == "gone";
        let ends = [0, 1].map(|end| match end == e {
            true if gone => {
                let mut end = Self::end(c, e, new[e].expect("a new socket"), e == 0, 0, 1, first);
                end.socket.reset();
                Some(end)
            }
            true => Some(Self::end(c, end, k, true, dups, ring, first)),
            false => new[end].map(|new| Self::end(c, end, new, end == 0, 0, 1, first)),
        });
        Self::of(steps, c, new, ends, first)
    }

    /// The end `e`, which has a socket.
    fn at(&self, e: usize) -> &End {
        self.ends[e].as_ref().expect("a socket at the end")
    }

    fn at_mut(&mut self, e: usize) -> &mut End {
        self.ends[e].as_mut().expect("a socket at the end")
    }

    /// This returns the fields that find a step of the socket of the end `e`
    /// now.
    fn when(&self, e: usize) -> Vec<(&'static str, Value)> {
        let mut when = vec![("k", self.socket(e))];
        if self.steps.ends {
            when.insert(0, ("e", Value::str(ENDS[e])));
        }
        when
    }

    /// When the timer of a socket expires, if one runs. A socket that has
    /// no remote does nothing when it is dispatched, so its timer counts as
    /// none: the keep-alive leaves one running in a socket that has closed.
    fn expiry(&self, e: usize) -> Option<Instant> {
        let socket = &self.at(e).socket;
        socket.tuple?;
        // A socket may wait to send its next reset. It sends it then, whatever
        // other timer runs.
        if let (State::Closed, Some(at)) = (socket.state, socket.reset_at)
            && self.at(e).now < at
        {
            return Some(at);
        }
        match socket.timer {
            Timer::Retransmit { expires_at } | Timer::ZeroWindowProbe { expires_at, .. } => {
                Some(expires_at)
            }
            Timer::Idle { keep_alive_at } => keep_alive_at,
            Timer::Close { expires_at } if self.steps.gone => Some(expires_at),
            _ => None,
        }
    }

    /// The model's number of the first octet that the program of the end `e`
    /// has not read.
    fn unread(&self, e: usize) -> i64 {
        let s = &self.at(e).socket;
        self.number(1 - e, s.remote_seq_no) - i64::from(s.rx_fin_received)
    }

    /// The socket of the model that the socket of an end is.
    fn socket(&self, e: usize) -> Value {
        let End { socket: s, now } = self.at(e);
        if self.steps.gone && s.tuple.is_none() {
            return Value::rec([("state", Value::str("gone"))]);
        }
        let read = self.unread(e);
        let taken = read + s.rx_buffer.len() as i64;
        let rcv = taken + i64::from(s.rx_fin_received);
        let held = s.assembler.iter_data().flat_map(|(from, to)| from..to);
        let told = s.remote_last_ack.expect("a segment was sent")
            + ((s.remote_last_win as usize) << self.shifts[e]);
        let timer = match s.timer {
            _ if s.state == State::Closed && s.reset_at.is_some_and(|at| *now < at) => "gap",
            Timer::Idle { .. } => "idle",
            Timer::Retransmit { .. } => "rto",
            Timer::FastRetransmit => "fast",
            Timer::ZeroWindowProbe { .. } => "probe",
            Timer::Close { .. } => "close",
        };
        // The model has an edge from the start, where the code has none
        // until the socket sends a segment that is no SYN.
        let far = match s.remote_adv_edge {
            Some(edge) => self.number(1 - e, edge),
            None => self.new[e].expect("a new socket").int("far"),
        };
        Value::rec([
            ("una", Value::Int(self.number(e, s.local_seq_no))),
            ("nxt", Value::Int(self.number(e, s.remote_last_seq))),
            ("max", Value::Int(self.number(e, s.remote_max_seq))),
            ("win", Value::Int(s.remote_win_len as i64)),
            ("widest", Value::Int(s.remote_win_max as i64)),
            ("timer", Value::str(timer)),
            ("dup", Value::Bool(s.local_rx_dup_acks >= 3)),
            ("rcv", Value::Int(rcv)),
            (
                "held",
                Value::Set(held.map(|at| Value::Int(taken + at as i64)).collect()),
            ),
            ("read", Value::Int(read)),
            ("owes", Value::Bool(s.ack_to_transmit())),
            ("told", Value::Int(self.number(1 - e, told))),
            ("far", Value::Int(far)),
            ("hush", Value::Bool(*now < s.challenge_ack_timer)),
            ("state", Value::str(name_of(s.state))),
            ("rsts", Value::Seq(self.resets(e))),
        ])
        .only(&self.steps.socket)
    }

    /// The numbers of the resets that the socket of an end has yet to send,
    /// in the order in which it sends them.
    fn resets(&self, e: usize) -> Vec<Value> {
        let s = &self.at(e).socket;
        if s.state != State::Closed {
            return Vec::new();
        }
        (1..=s.resets_left)
            .rev()
            .map(|left| {
                let seq = s.reset_seqs[usize::from(left % s.reset_numbers)];
                Value::Int(self.number(e, seq))
            })
            .collect()
    }

    /// The segment of the model that a segment from an end is.
    fn segment(&self, e: usize, sent: &Segment) -> Value {
        let all = Value::rec([
            ("seq", Value::Int(self.number(e, sent.seq_number))),
            ("len", Value::Int(sent.payload.len() as i64)),
            // A reset of the interface has no ACK, and the model gives it
            // the number -1.
            (
                "ack",
                Value::Int(sent.ack_number.map_or(-1, |ack| self.number(1 - e, ack))),
            ),
            (
                "win",
                Value::Int(i64::from(sent.window_len) << self.shifts[e]),
            ),
            ("fin", Value::Bool(sent.control == TcpControl::Fin)),
            ("rst", Value::Bool(sent.control == TcpControl::Rst)),
        ]);
        match &self.steps.segment {
            Some(names) => all.only(names),
            None => all,
        }
    }

    /// The segment from an end that a segment of the model is.
    fn arriving(&self, e: usize, g: &Value) -> Segment {
        let (seq, len) = (g.int("seq"), g.int("len"));
        let fin = g.has("fin") && g.bool("fin");
        let rst = g.has("rst") && g.bool("rst");
        let ack = g.int("ack");
        let segment = Segment {
            control: match (fin, rst) {
                (_, true) => TcpControl::Rst,
                (true, false) => TcpControl::Fin,
                (false, false) => TcpControl::None,
            },
            seq_number: self.first[e] + seq as usize,
            ack_number: (ack >= 0).then(|| self.first[1 - e] + ack as usize),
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
    /// wider one, as that of a socket that has no congestion controller
    /// does. The state leaves out the clock, the estimate of the round-trip
    /// time and the rest of the controller. Those change the time of a timer
    /// and how the window grows, so the search can miss a state that they
    /// alone lead to.
    fn state(&self) -> String {
        let ends = [0, 1].map(|e| {
            if self.ends[e].is_none() {
                return String::from("any TCP");
            }
            let way = self.way[e]
                .iter()
                .map(|sent| (self.segment(e, sent), sent.control));
            format!("{} {:?}", self.kept(e), way.collect::<Vec<_>>())
        });
        format!("{ends:?} {} {}", self.lost, self.swapped)
    }

    /// What `state` has of the socket of the end `e`.
    fn kept(&self, e: usize) -> String {
        let s = &self.at(e).socket;
        let data = size(self.c, "data", e) as usize;
        let rest = (
            s.local_rx_dup_acks.min(4),
            s.pending_fast_retransmit,
            s.local_rx_last_ack.map(|at| self.number(e, at)),
            s.congestion_controller.inner().window().min(data),
        );
        format!("{} {rest:?}", self.socket(e))
    }

    /// The events that can come next, and the events that the file has a
    /// step for but the path does not let come: a timer, the end of the
    /// second after a challenge ACK, and a timeout. An end that is any TCP
    /// sends each segment that the file has for the socket, and has no event
    /// of its own.
    fn events(&self) -> Result<(Vec<Event<'a>>, Vec<Event<'a>>), String> {
        let way = Value::rec([0, 1].map(|e| (ENDS[e], Value::Int(self.way[e].len() as i64))));
        let mut when = vec![("way", way.clone()), ("lost", Value::Int(self.lost))];
        if self.steps.swapped {
            when.push(("swapped", Value::Int(self.swapped)));
        }
        let gone = (0..2).filter(|&e| {
            self.ends[e]
                .as_ref()
                .is_some_and(|end| end.socket.tuple.is_none())
        });
        let gone = Value::Set(gone.map(|e| Value::str(ENDS[e])).collect());
        if self.steps.silent {
            when.push(("gone", gone.clone()));
        }
        let path = self
            .steps
            .find(self.c, "path", &when)
            .ok_or_else(|| {
                format!(
                    "the model has no path that carries {way}, has lost {}, has carried {} past an older one and has the ends {gone} gone",
                    self.lost, self.swapped
                )
            })?;
        let expires = path.bool("expires");
        let (mut events, mut leaves) = (Vec::new(), Vec::new());
        for e in 0..2 {
            let Some(End { socket: s, now }) = &self.ends[e] else {
                continue;
            };
            // The timer of TIME-WAIT ends the connection only where the
            // socket has nothing to send first, as the file says. A socket
            // whose connection has ended does nothing at its timer, and the
            // model has no tick or read for it.
            let ended = self.steps.gone && s.tuple.is_none();
            let timer = self.expiry(e).is_some()
                && (s.state != State::TimeWait
                    || self.steps.find(self.c, "timer", &self.when(e)).is_some());
            let tick = *now < s.challenge_ack_timer && !ended;
            // The oldest segment on the path may arrive, and any other while
            // the path may carry more past an older one.
            let swaps = self.steps.swapped && path.bool("swaps");
            // The file says which socket has a timeout, and the model lets
            // it expire where the path says.
            let timeout =
                self.steps.silent && self.steps.find(self.c, "timeout", &self.when(e)).is_some();
            let silent = self.steps.silent && path.set("silent").contains(&Value::str(ENDS[e]));
            let arriving: Vec<(usize, Option<&'a Value>)> = match &self.ends[1 - e] {
                Some(_) if swaps => (0..self.way[1 - e].len()).map(|at| (at, None)).collect(),
                Some(_) if self.way[1 - e].is_empty() => Vec::new(),
                Some(_) => vec![(0, None)],
                // The model lets any TCP send a segment in each state.
                None => match self.steps.arriving(self.c, &self.when(e)) {
                    [] => Err(format!(
                        "the model has no segment that any TCP sends to {}",
                        self.socket(e)
                    ))?,
                    all => all.iter().map(|g| (0, Some(g))).collect(),
                },
            };
            let event = |kind, lose, g, cap, third| Event {
                kind,
                e,
                lose,
                g,
                at: 0,
                cap,
                third,
            };
            let caps = self.caps(e);
            for lose in [false, true] {
                if lose && !path.bool("loses") {
                    break;
                }
                for &cap in &caps.dispatch {
                    events.push(event(Kind::Dispatch, lose, None, cap, false));
                }
                if timer && expires {
                    for &cap in &caps.timer {
                        events.push(event(Kind::Timer, lose, None, cap, false));
                    }
                }
                if timeout && expires && silent {
                    events.push(event(Kind::Timeout, lose, None, None, false));
                }
                for &(at, g) in &arriving {
                    events.push(Event {
                        at,
                        ..event(Kind::Deliver, lose, g, None, false)
                    });
                    if self.may_be_third(e, at, g) {
                        events.push(Event {
                            at,
                            ..event(Kind::Deliver, lose, g, None, true)
                        });
                    }
                }
            }
            if tick && expires {
                events.push(event(Kind::Tick, false, None, None, false));
            }
            // What the socket does at these rests on the socket alone, and
            // what the path does with a segment that it sends does not
            // matter.
            if timer && !expires {
                for &cap in &caps.timer {
                    leaves.push(event(Kind::Timer, false, None, cap, false));
                }
            }
            if tick && !expires {
                leaves.push(event(Kind::Tick, false, None, None, false));
            }
            if timeout && !(expires && silent) {
                leaves.push(event(Kind::Timeout, false, None, None, false));
            }
            if self.c.set("reads").contains(&Value::str(ENDS[e]))
                && !s.rx_buffer.is_empty()
                && !ended
            {
                events.push(event(Kind::Read, false, None, None, false));
            }
            // The test does not say when a program closes its stream: the
            // file does.
            if self.steps.find(self.c, "close", &self.when(e)).is_some() {
                events.push(event(Kind::Close, false, None, None, false));
            }
            // Nor when a program aborts the connection, or resets it as the
            // library does at the close of its tunnel.
            if self.steps.find(self.c, "abort", &self.when(e)).is_some() {
                events.push(event(Kind::Abort, false, None, None, false));
            }
            if self.steps.find(self.c, "reset", &self.when(e)).is_some() {
                events.push(event(Kind::Reset, false, None, None, false));
                events.push(event(Kind::ResetLater, false, None, None, false));
            }
        }
        Ok((events, leaves))
    }

    /// The model has no congestion window, and lets a socket send fewer
    /// octets than the window of the remote and a segment have room for, as
    /// any congestion window may have it do. So the test has the socket send
    /// with no cap on its congestion window, and with each cap that leaves
    /// room for fewer octets than a segment and the stream of the end have.
    /// A socket that has no octet in flight has room for one at the least.
    /// After a retransmission timeout, the socket has none in flight. With
    /// no cap, a socket sends what it sends with any window that has room
    /// for a segment and the stream, and with the cap of the octets in
    /// flight what it sends with a window that has no room. So a socket
    /// that has no congestion controller sends with the caps what it sends
    /// with any window.
    fn caps(&self, e: usize) -> Caps {
        let s = &self.at(e).socket;
        let most = size(self.c, "mss", e).min(size(self.c, "data", e)) as usize;
        let flight = s.remote_last_seq - s.local_seq_no;
        let least = usize::from(flight == 0);
        let dispatch = (least..most).map(|n| Some(flight + n));
        let timer = (1..most).map(Some);
        Caps {
            dispatch: [None].into_iter().chain(dispatch).collect(),
            timer: [None].into_iter().chain(timer).collect(),
        }
    }

    /// Says whether the segment that may arrive at the socket of the end
    /// `e` could be a duplicate ACK that the socket has not counted three
    /// of. The code counts a segment that has no data, with a FIN or
    /// without, and so does the model, which lets any duplicate ACK be the
    /// third. A reset is none.
    fn may_be_third(&self, e: usize, at: usize, g: Option<&Value>) -> bool {
        let s = &self.at(e).socket;
        let empty = match g {
            Some(g) => g.int("len") == 0 && !(g.has("rst") && g.bool("rst")),
            None => {
                let next = &self.way[1 - e][at];
                next.payload.is_empty() && next.control != TcpControl::Rst
            }
        };
        empty && s.local_rx_dup_acks < 2
    }

    /// The socket is dispatched, and sends one segment at the most.
    fn dispatch(&mut self, cx: &mut Context, e: usize) -> Option<Segment> {
        let End { socket, now } = self.at_mut(e);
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
        resets: bool,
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
        // A socket that has closed takes no segment. The interface answers
        // one that is no reset with a reset, where the model has resets.
        if !socket.accepts(cx, &ip_repr, &repr) {
            assert_eq!(
                socket.state,
                State::Closed,
                "a socket that takes no segment"
            );
            return (resets && repr.control != TcpControl::Rst)
                .then(|| Socket::rst_reply(&ip_repr, &repr));
        }
        socket.process(cx, &ip_repr, &repr)
    }

    /// A segment from the other end arrives.
    fn deliver(&mut self, cx: &mut Context, e: usize, segment: &Segment) -> Option<Segment> {
        let resets = self.steps.gone;
        let End { socket, now } = self.at_mut(e);
        cx.set_now(*now);
        let repr = TcpRepr {
            src_port: REMOTE_PORT,
            dst_port: LOCAL_PORT,
            control: segment.control,
            seq_number: segment.seq_number,
            ack_number: segment.ack_number,
            window_len: segment.window_len,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &segment.payload,
        };
        Self::arrive(cx, socket, &repr, resets).map(|(_, reply)| Segment::of(&reply))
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
        let from = self.unread(e);
        let socket = &mut self.at_mut(e).socket;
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
        // The octet of a keep-alive is before every octet that is not
        // acknowledged, and RFC 1122 lets it be any octet.
        if let Some(sent) = sent {
            let seq = self.number(e, sent.seq_number);
            let una = self.number(e, self.at(e).socket.local_seq_no);
            for (at, data) in sent.payload.iter().enumerate() {
                if seq + at as i64 >= una {
                    Self::same(e, "sent", e, seq + at as i64, *data)?;
                }
            }
        }
        let read = self.unread(e);
        let socket = &mut self.at_mut(e).socket;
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
    ) -> Result<Value, String> {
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
            return Ok(did);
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
        event: Event<'a>,
    ) -> Result<(Option<Segment>, Option<Segment>), String> {
        let e = event.e;
        self.at_mut(e).socket.cwnd_cap = event.cap;
        if event.third {
            self.at_mut(e).socket.local_rx_dup_acks = 2;
        }
        let happened = self.happen_now(cx, event);
        self.at_mut(e).socket.cwnd_cap = None;
        happened
    }

    fn happen_now(
        &mut self,
        cx: &mut Context,
        event: Event<'a>,
    ) -> Result<(Option<Segment>, Option<Segment>), String> {
        let e = event.e;
        Ok(match event.kind {
            Kind::Dispatch => (self.dispatch(cx, e), None),
            Kind::Timer => {
                // The clock goes to the time of the timer. The second after
                // a challenge ACK ends at a time of its own in the model, so
                // its end goes on with the clock.
                let expiry = self.expiry(e).expect("a timer");
                let End { socket, now } = self.at_mut(e);
                // Were the clock to go as far as the timeout, the socket
                // would end a connection that the model keeps, and the
                // cause would be the clock of the test and not the code.
                if let (Some(heard), Some(timeout)) = (socket.remote_last_ts, socket.timeout)
                    && expiry >= heard + timeout
                {
                    return Err(format!(
                        "the timer of {} expires when it has heard nothing from the remote for {}, and its timeout is {timeout}",
                        ENDS[e],
                        expiry - heard
                    ));
                }
                socket.challenge_ack_timer += expiry - *now;
                *now = expiry;
                (self.dispatch(cx, e), None)
            }
            Kind::Deliver => {
                let segment = match event.g {
                    Some(g) => self.arriving(1 - e, g),
                    None => {
                        self.swapped += i64::from(event.at > 0);
                        self.way[1 - e].remove(event.at).expect("a segment")
                    }
                };
                (self.deliver(cx, e, &segment), Some(segment))
            }
            Kind::Tick => {
                let end = self.at_mut(e);
                end.socket.challenge_ack_timer = end.now;
                (None, None)
            }
            Kind::Read => {
                self.read(e)?;
                (None, None)
            }
            Kind::Close => {
                self.at_mut(e).socket.close();
                (None, None)
            }
            Kind::Abort => {
                self.at_mut(e).socket.abort();
                (None, None)
            }
            Kind::Reset | Kind::ResetLater => {
                let End { socket, now } = self.at_mut(e);
                let at = match event.kind {
                    Kind::ResetLater => *now + RESET_GAP,
                    _ => *now,
                };
                socket.abort_with_resets(RESET_COPIES, RESET_GAP, at);
                (None, None)
            }
            Kind::Timeout => {
                // The clock goes to the time when the socket has heard
                // nothing from the remote for as long as its timeout, as for
                // a timer.
                let End { socket, now } = self.at_mut(e);
                let heard = socket.remote_last_ts.expect("a time of the remote");
                let at = (heard + socket.timeout.expect("a timeout")).max(*now);
                socket.challenge_ack_timer += at - *now;
                *now = at;
                (self.dispatch(cx, e), None)
            }
        })
    }

    /// The path carries what a socket sent, or loses it. An end that is
    /// any TCP takes it at once.
    fn carry(&mut self, event: Event, sent: Option<Segment>) {
        match sent {
            None => (),
            Some(_) if self.ends[1 - event.e].is_none() => (),
            Some(_) if event.lose => self.lost += 1,
            Some(sent) => self.way[event.e].push_back(sent),
        }
    }

    /// An event happens, and the model must allow what the socket does. The
    /// answer is false when the event says that the path loses a segment and
    /// the socket sends none, for the path then has nothing to lose.
    /// Otherwise the answer is true.
    fn step(&mut self, cx: &mut Context, event: Event<'a>) -> Result<(bool, Value), String> {
        let e = event.e;
        let mut when = self.when(e);
        let act = event.kind.act();
        let (sent, arrived) = self
            .happen(cx, event)
            .map_err(|why| format!("at the {}\n  {why}", Self::named(act, &when)))?;
        if let Some(arrived) = &arrived {
            when.push(("g", self.segment(1 - e, arrived)));
        }
        let did = self.allowed(act, e, &when, sent.as_ref())?;
        self.octets(e, sent.as_ref())
            .map_err(|why| format!("at the {}\n  {why}", Self::named(act, &when)))?;
        // The clock of an end goes on only when the test has a timer expire.
        // So a timer that is due now was left as it was, or was set to no
        // later time.
        if self.expiry(e).is_some_and(|at| at <= self.at(e).now) {
            return Err(format!(
                "at the {}\n  the timer of {} is due afterwards",
                Self::named(act, &when),
                ENDS[e]
            ));
        }
        let came = sent.is_some() || !event.lose;
        self.carry(event, sent);
        Ok((came, did))
    }
}

/// The socket of each end in the model when the handshake is over, and
/// none for an end that is any TCP.
fn new<'a>(steps: &'a Steps, c: &Value) -> [Option<&'a Value>; 2] {
    [0, 1].map(|e| {
        has_socket(c, e).then(|| {
            let new = steps.find(c, "new", &[("e", Value::str(ENDS[e]))]);
            new.unwrap_or_else(|| panic!("no new socket of {} in {c}", ENDS[e]))
                .field("k")
        })
    })
}

/// Makes a socket for each step of a configuration, and has the event of
/// the step happen to it. It then dispatches the socket once more where the
/// file has a step for the socket afterwards. Returns the count of the
/// steps. A fast retransmission comes with the third duplicate ACK, and the
/// model lets any duplicate ACK be the third. So a segment arrives at a
/// socket three times where the model says that no fast retransmission has
/// come: the socket has then counted no duplicate ACK, one, or two.
fn each(steps: &Steps, c: &Value, first: [TcpSeqNumber; 2], cx: &mut Context) -> usize {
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
            "close" => Kind::Close,
            "abort" => Kind::Abort,
            "reset" => Kind::Reset,
            "timeout" => Kind::Timeout,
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
        // smaller count. A socket whose connection has ended has none.
        let counts: &[u8] = match (k.has("dup") && k.bool("dup"), kind) {
            (true, _) => &[3],
            (false, Kind::Deliver) => &[0, 1, 2],
            (false, _) => &[0],
        };
        // The transmit buffer can begin anywhere in its storage, and a
        // segment that the socket sends ends where the storage does.
        let rings = match kind {
            Kind::Dispatch | Kind::Timer => 0..size(c, "data", e).max(1) as usize,
            _ => 1..2,
        };
        let mut took = BTreeSet::new();
        for &dups in counts {
            for ring in rings.clone() {
                let tries: Vec<(Kind, Option<usize>)> = {
                    let world = World::made(steps, c, new, first, e, k, dups, ring);
                    let with = |caps: Vec<Option<usize>>| {
                        caps.into_iter().map(|cap| (kind, cap)).collect()
                    };
                    match kind {
                        Kind::Dispatch => with(world.caps(e).dispatch),
                        Kind::Timer => with(world.caps(e).timer),
                        // A program has the first reset leave at once, or later.
                        Kind::Reset => vec![(Kind::Reset, None), (Kind::ResetLater, None)],
                        _ => vec![(kind, None)],
                    }
                };
                for (kind, cap) in tries {
                    let mut world = World::made(steps, c, new, first, e, k, dups, ring);
                    assert_eq!(world.socket(e), *k, "the socket that was made");
                    let differs = |then: &str, why: String| -> ! {
                        panic!(
                            "the code and the model differ in the configuration\n    {c}\n  \
                             with the first numbers {first:?}, \
                             at a socket that was made for a step, with {dups} duplicate ACKs counted, \
                             a transmit buffer that begins at {ring}, a cap of {cap:?} and the event {kind:?}{then}\n  {why}"
                        )
                    };
                    let event = Event {
                        kind,
                        e,
                        lose: false,
                        g: (kind == Kind::Deliver).then(|| when.field("g")),
                        at: 0,
                        cap,
                        third: false,
                    };
                    match world.step(cx, event) {
                        Err(why) => differs("", why),
                        Ok((_, did)) => took.insert(did),
                    };
                    // The step can leave a value in a socket field that the model does
                    // not name. That value shows when the socket is dispatched next.
                    // The file has a timer step also where the path lets no timer
                    // expire, and the model can then have no step for the socket
                    // afterwards.
                    if steps.find(c, "dispatch", &world.when(e)).is_some() {
                        let event = Event {
                            kind: Kind::Dispatch,
                            g: None,
                            cap: None,
                            ..event
                        };
                        if let Err(why) = world.step(cx, event) {
                            let made = World::named(when.text("act"), &fields);
                            differs(&format!(", when it is dispatched after the {made}"), why);
                        }
                    }
                }
            }
        }
        // The test then checks the other way. Each outcome that the model
        // allows must be one that a socket took, with some count of
        // duplicate ACKs, some place of the transmit buffer and some cap.
        let made = World::named(when.text("act"), &fields);
        for out in steps.found[when].1.set("outs") {
            assert!(
                took.contains(out),
                "the model allows more than the code does in the configuration\n    {c}\n  \
                 no socket that was made for the step\n    {made}\n  came to the outcome\n    {out}"
            );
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
/// that is tried from it. Where the path does not let a timer, a tick or a
/// timeout come, the search has each that the file has a step for happen
/// all the same, once for each socket that it tells apart, and does not go
/// on from there. The sockets have the congestion controller of a new
/// socket where `controlled` says so, and else none.
fn explore(
    steps: &Steps,
    c: &Value,
    first: [TcpSeqNumber; 2],
    controlled: bool,
    cx: &mut Context,
) -> usize {
    let new = new(steps, c);
    let begun = World::new(steps, c, new, first, controlled, cx);
    for (e, new) in new.iter().enumerate() {
        if let Some(new) = new {
            assert_eq!(begun.socket(e), **new, "the new socket of {}", ENDS[e]);
        }
    }
    // Each state has the state before it and the event that led from
    // there. The first state has none.
    let mut states: Vec<Option<(usize, Event)>> = vec![None];
    let mut seen = HashSet::from([begun.state()]);
    // The ends whose socket has had the events that the path did not let
    // come, by what the search tells apart of the socket.
    let mut tried = HashSet::new();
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
            let mut world = World::new(steps, c, new, first, controlled, cx);
            for event in &events {
                let (sent, _) = world.happen(cx, *event).expect("an event that passed");
                world.carry(*event, sent);
            }
            world
        };
        let differs = |event: Option<Event>, why: String| -> ! {
            let mut text = format!(
                "the code and the model differ in the configuration\n    {c}\n  with the first numbers {first:?}, after the events\n"
            );
            for event in events.iter().chain(&event) {
                text += &format!("    {event}\n");
            }
            panic!("{text}  {why}")
        };
        let world = again(cx);
        let (next, leaves) = world.events().unwrap_or_else(|why| differs(None, why));
        let fresh = [0, 1].map(|e| world.ends[e].is_some() && tried.insert((e, world.kept(e))));
        for event in next {
            let mut world = again(cx);
            match world.step(cx, event) {
                Err(why) => differs(Some(event), why),
                Ok((false, _)) => (),
                Ok((true, _)) => {
                    if seen.insert(world.state()) {
                        states.push(Some((at, event)));
                    }
                }
            }
        }
        for event in leaves.into_iter().filter(|event| fresh[event.e]) {
            let mut world = again(cx);
            if let Err(why) = world.step(cx, event) {
                differs(
                    Some(event),
                    format!("{why}\n  where the path does not let it come"),
                );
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
    assert_eq!(Text { rest: "-1" }.value(), Value::Int(-1));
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
        r#"g |-> [seq |-> 0, fin |-> TRUE], outs |-> {}]"#,
        "\n",
        r#"[c |-> [data |-> 1], act |-> "close", k |-> [una |-> 1, timer |-> "idle"], "#,
        r#"outs |-> {[k |-> [una |-> 1, timer |-> "idle"], out |-> <<>>]}]"#,
    ));
    assert_eq!(
        steps.segment,
        Some(BTreeSet::from(["fin".into(), "seq".into()]))
    );
    let cut = value.field("k").clone().only(&steps.socket);
    assert_eq!(format!("{cut}"), r#"[timer |-> "idle", una |-> 0]"#);
    let c = Value::rec([("data", Value::Int(1))]);
    let k = Value::rec([("una", Value::Int(1)), ("timer", Value::str("idle"))]);
    assert_eq!(
        steps
            .find(&c, "close", &[("k", k)])
            .unwrap()
            .set("outs")
            .len(),
        1
    );
    // A state of the model is one of the code.
    for (name, state) in STATES {
        assert_eq!((state_named(name), name_of(state)), (state, name));
    }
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
    let configurations = steps.configurations();
    assert!(!configurations.is_empty(), "the file has no step");
    // Each configuration is held to the file apart from the others, on as
    // many threads as the computer runs at once. A thread takes the
    // configuration with the most lines of those left, and the test says
    // what came of each in the order of the file.
    let mut order: Vec<usize> = (0..configurations.len()).collect();
    let size = |c: &Value| steps.lines.iter().filter(|(of, _)| of == c).count();
    let sizes: Vec<usize> = configurations.iter().map(size).collect();
    order.sort_by_key(|&at| std::cmp::Reverse(sizes[at]));
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let said: Vec<Mutex<String>> = configurations.iter().map(|_| Mutex::default()).collect();
    // Of the configurations that have two sockets, the steps that the
    // searches came to, and all their steps.
    let searched = [AtomicUsize::new(0), AtomicUsize::new(0)];
    // The second search has the congestion controller that a new socket
    // has, which the features of the library make Cubic.
    let buffer = || SocketBuffer::new(Vec::new());
    let control = Socket::new(buffer(), buffer()).congestion_control();
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads.min(configurations.len()) {
            scope.spawn(|| {
                // A thread that panics stops the others before they take
                // another configuration.
                struct Stop<'a>(&'a AtomicBool);
                impl Drop for Stop<'_> {
                    fn drop(&mut self) {
                        if std::thread::panicking() {
                            self.0.store(true, Ordering::Relaxed);
                        }
                    }
                }
                let _stop = Stop(&failed);
                let (iface, _, _) = crate::tests::setup(crate::phy::Medium::Ip);
                let mut cx = iface.inner;
                while !failed.load(Ordering::Relaxed) {
                    let Some(&at) = order.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    let c = &configurations[at];
                    let first = FIRSTS[at % FIRSTS.len()];
                    let states = explore(&steps, c, first, false, &mut cx);
                    let controlled = (control != CongestionControl::None)
                        .then(|| explore(&steps, c, first, true, &mut cx));
                    if has_socket(c, 0) && has_socket(c, 1) {
                        let counts = steps.counts(c);
                        for (n, count) in searched.iter().zip(counts) {
                            n.fetch_add(count, Ordering::Relaxed);
                        }
                    }
                    let with = controlled.map_or(String::new(), |n| {
                        format!(" and to {n} with {control:?}")
                    });
                    let mut text = format!(
                        "{c}\n  the searches came to {states} states with no congestion controller{with}, \
                         and to these of the steps: {}\n",
                        steps.met(c)
                    );
                    let numbers = first.map(|n| n.0 as u32);
                    text += &format!("  the streams began at {} and {}\n", numbers[0], numbers[1]);
                    if World::shaken(&steps, c, new(&steps, c), first, &mut cx).is_some() {
                        text += "  the sockets began with a handshake\n";
                    }
                    // A socket made for a step costs little next to the
                    // search, so the second part takes each pair.
                    let made = FIRSTS.map(|first| each(&steps, c, first, &mut cx));
                    text += &format!(
                        "  a socket was made for each of {} steps, with each pair of first numbers\n",
                        made[0]
                    );
                    *said[at].lock().unwrap() = text;
                }
            });
        }
    });
    for text in said {
        print!("{}", text.into_inner().unwrap());
    }
    let [met, all] = searched.map(|n| n.into_inner());
    println!("the searches of two sockets came to {met} of their {all} steps");
    println!("{} lines, held to {file}", steps.lines.len());
}
