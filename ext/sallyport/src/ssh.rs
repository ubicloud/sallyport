//! An SSH client in Rust, behind a C ABI that Ruby binds with Fiddle.
//!
//! A session runs over a connection of a tunnel, through a pair in
//! memory (mem.rs): no descriptor stands between the tunnel's thread and
//! the client (sps_open_tunnel). It can also run over any stream socket
//! that Ruby hands it (sps_open).
//!
//! This is an experiment, to compare with Net::SSH. It is russh on a
//! runtime of tokio that the library starts once. The SSH protocol and
//! its cryptography are done on the runtime's threads, so Ruby's threads
//! hold the GVL only while they move plain bytes.
//!
//! No call here waits for the server, as no call of sallyport waits for
//! the tunnel. Each call returns a descriptor at once, and what happens
//! arrives on it. So Ruby waits in its own I/O, where IO.select, a
//! deadline, Thread#kill and Timeout reach it, and one thread can drive
//! as many sessions as it has descriptors. Closing a descriptor is how
//! Ruby ends what it stands for: a session, a command or a forward.
//!
//! The descriptors of a session and of a command are SOCK_SEQPACKET
//! pairs, so that each message keeps its bounds. The first byte of a
//! message says what it is. Those of a session:
//!
//! - `O` new key: the session is open and authenticated. `new` is 1 if
//!   the host key was not known, and `key` is the host key in the format
//!   of authorized_keys.
//! - `E` kind text: the session did not open, and the descriptor ends.
//!   `kind` is `T` for a timeout, `K` for a host key that does not match,
//!   `A` for keys that the server refused, and `C` for anything else.
//! - `H` matched keys: the server announced its host keys
//!   (hostkeys-00@openssh.com). `matched` is 1 if one of them is known,
//!   and `keys` has the new ones that it proved it holds, a line each.
//! - `D` text: the session has ended, as the server or a keepalive that
//!   was not answered ended it. The descriptor ends after it.
//!
//! Those of a command, from the library:
//!
//! - `S`: the server has taken the command.
//! - `E` text: it has not, and the descriptor ends.
//! - `1` bytes, `2` bytes: standard output and standard error.
//! - `X` status: the exit status, four bytes big-endian.
//! - `G` name: the signal that ended the command.
//!
//! The descriptor ends when the server closes the channel. Each message
//! that Ruby writes to it is input for the command, and a shutdown for
//! writing is the end of the input.
//!
//! The descriptor of a forward is a stream. Its first byte is 0 if the
//! server opened the channel, and then it carries the channel's bytes.
//! Any other first byte is followed by the reason, and the end.

use crate::mem;
use russh::client::{self, Handle};
use russh::keys::{decode_secret_key, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{cipher, ChannelMsg, Disconnect, Preferred, Sig};
use std::borrow::Cow;
use std::ffi::{c_char, c_int, CStr};
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch, Notify};

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        // SALLYPORT_SSH_THREADS sets the runtime's threads, which is two
        // by default.
        let threads = std::env::var("SALLYPORT_SSH_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(2);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .thread_name("sallyport-ssh")
            .enable_all()
            .build()
            .expect("a runtime")
    })
}

/// A socket of the kind SOCK_SEQPACKET, on the runtime.
struct Seq(AsyncFd<OwnedFd>);

impl Seq {
    fn new(fd: OwnedFd) -> io::Result<Seq> {
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // The descriptor is ours alone, as register asks.
        unsafe { AsyncFd::register(fd) }.map(Seq).map_err(|e| io::Error::other(e.to_string()))
    }

    /// Sends one message, made of the parts. Fails with EPIPE if Ruby
    /// has closed its end.
    async fn send(&self, parts: &[&[u8]]) -> io::Result<()> {
        loop {
            let mut ready = self.0.writable().await?;
            // The iovecs are made inside, so that no raw pointer is held
            // across an await.
            let sent = ready.try_io(|fd| {
                let iov: Vec<libc::iovec> =
                    parts.iter().map(|p| libc::iovec { iov_base: p.as_ptr() as *mut _, iov_len: p.len() }).collect();
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = iov.as_ptr() as *mut _;
                msg.msg_iovlen = iov.len() as _;
                let n = unsafe { libc::sendmsg(fd.as_raw_fd(), &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            if let Ok(result) = sent {
                return result;
            }
        }
    }

    /// Waits until Ruby has closed its end. A shutdown for writing is
    /// not that: it is the end of the input. A close hangs the socket up,
    /// and poll says so. epoll's readiness would say it too, but tokio
    /// keeps "read closed" for good once Ruby has shut its end for
    /// writing, and would not wait again. So this looks five times a
    /// second, with a call that takes no readiness from send and recv.
    async fn closed(&self) {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut poll = libc::pollfd { fd: self.0.as_raw_fd(), events: 0, revents: 0 };
            if unsafe { libc::poll(&mut poll, 1, 0) } > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                return;
            }
        }
    }

    /// Waits for the end, when Ruby sends nothing on the descriptor.
    async fn ended(&self) {
        let mut buf = [0u8; 1];
        while let Ok(n) = self.recv(&mut buf).await {
            if n == 0 {
                return;
            }
        }
    }

    /// Receives one message. Returns 0 at the end, when Ruby has shut
    /// its end for writing or closed it.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.0.readable().await?;
            let got = ready.try_io(|fd| {
                let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            if let Ok(result) = got {
                return result;
            }
        }
    }
}

fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The first two fields of a key in the format of authorized_keys,
/// which leaves out the comment.
fn key_line(key: &PublicKey) -> String {
    let text = key.to_openssh().unwrap_or_default();
    text.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[derive(Clone, Copy, PartialEq)]
enum Verify {
    /// Takes any host key.
    Never,
    /// Takes a key if none is known, and else one of those that are.
    AcceptNew,
    /// Takes one of the keys that are known.
    Always,
}

/// What the handler, and the proof of host keys, tell the session's
/// task.
enum Event {
    Announced(Vec<PublicKey>),
    Proven { matched: bool, keys: Vec<String> },
    Ended(String),
}

struct Client {
    verify: Verify,
    known: Vec<String>,
    /// The host key, once the server has shown it.
    seen: Arc<Mutex<Option<String>>>,
    events: mpsc::UnboundedSender<Event>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        let line = key_line(key);
        let known = self.known.contains(&line);
        *self.seen.lock().unwrap() = Some(line);
        Ok(match self.verify {
            Verify::Never => true,
            Verify::AcceptNew => self.known.is_empty() || known,
            Verify::Always => known,
        })
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.events.send(Event::Announced(keys));
        Ok(())
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        let text = match &reason {
            client::DisconnectReason::ReceivedDisconnect(info) => format!("the server disconnected: {info:?}"),
            client::DisconnectReason::Error(e) => e.to_string(),
        };
        let _ = self.events.send(Event::Ended(text));
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

#[derive(Clone)]
enum State {
    Opening,
    Open(Arc<Handle<Client>>),
    Dead(String),
}

/// What Ruby holds of a session, besides its descriptor.
pub struct Session {
    state: watch::Receiver<State>,
    /// sps_close ends the session through this, for a session that
    /// tells a hub and so has no descriptor of its own to close.
    close: Arc<Notify>,
}

/// Where a session tells Ruby what happens to it: a descriptor of its
/// own, or a hub that many sessions share, where each message starts
/// with the session's number, four bytes big-endian.
enum Ctl {
    Own(Seq),
    Hub(Arc<Seq>, [u8; 4]),
}

impl Ctl {
    async fn send(&self, parts: &[&[u8]]) -> io::Result<()> {
        match self {
            Ctl::Own(seq) => seq.send(parts).await,
            Ctl::Hub(hub, id) => {
                let mut all = vec![&id[..]];
                all.extend_from_slice(parts);
                hub.send(&all).await
            }
        }
    }

    /// Waits until Ruby closes the session's own descriptor. A session
    /// on a hub waits for sps_close alone.
    async fn ended(&self) {
        match self {
            Ctl::Own(seq) => seq.ended().await,
            Ctl::Hub(..) => std::future::pending().await,
        }
    }
}

/// What Ruby holds of a hub.
pub struct Hub(Arc<Seq>);

impl Session {
    /// Waits until the session has opened or failed.
    async fn handle(&self) -> Result<Arc<Handle<Client>>, String> {
        let mut state = self.state.clone();
        loop {
            match &*state.borrow_and_update() {
                State::Opening => {}
                State::Open(handle) => return Ok(handle.clone()),
                State::Dead(why) => return Err(why.clone()),
            }
            if state.changed().await.is_err() {
                return Err("the session has ended".into());
            }
        }
    }
}

struct Options {
    user: String,
    keys: Vec<PrivateKey>,
    known: Vec<String>,
    verify: Verify,
    handshake: Duration,
    keepalive: Option<Duration>,
    keepalive_max: usize,
}

/// The ciphers to offer, from SALLYPORT_SSH_CIPHER, or russh's own
/// order.
fn ciphers() -> Cow<'static, [cipher::Name]> {
    let all =
        [cipher::CHACHA20_POLY1305, cipher::AES_128_GCM, cipher::AES_256_GCM, cipher::AES_128_CTR, cipher::AES_256_CTR];
    match std::env::var("SALLYPORT_SSH_CIPHER") {
        Ok(want) => Cow::Owned(all.into_iter().filter(|c| c.as_ref() == want).collect()),
        Err(_) => Preferred::default().cipher,
    }
}

fn failure(kind: u8, text: &str) -> Vec<u8> {
    [&[b'E', kind][..], text.as_bytes()].concat()
}

/// Opens the session, and returns its handle and the message for Ruby.
async fn open<S: Transport>(
    stream: impl Future<Output = Result<S, String>>,
    o: &Options,
    seen: Arc<Mutex<Option<String>>>,
    events: mpsc::UnboundedSender<Event>,
) -> Result<(Handle<Client>, Vec<u8>), Vec<u8>> {
    let config = client::Config {
        preferred: Preferred { cipher: ciphers(), ..Default::default() },
        // Net::SSH grants a window of 2 MiB, and so does this.
        window_size: 2 << 20,
        keepalive_interval: o.keepalive,
        keepalive_max: o.keepalive_max,
        ..Default::default()
    };
    let client = Client { verify: o.verify, known: o.known.clone(), seen: seen.clone(), events };
    let work = async {
        let stream = stream.await.map_err(|e| failure(b'C', &e))?;
        let mut handle = match client::connect_stream(Arc::new(config), stream, client).await {
            Ok(handle) => handle,
            Err(russh::Error::UnknownKey) => return Err(failure(b'K', "the host key does not match")),
            Err(e) => return Err(failure(b'C', &e.to_string())),
        };
        // Each key is tried in turn, as Net::SSH tries each of key_data.
        for key in &o.keys {
            let hash = handle.best_supported_rsa_hash().await.map_err(|e| failure(b'C', &e.to_string()))?.flatten();
            let auth = handle
                .authenticate_publickey(o.user.clone(), PrivateKeyWithHashAlg::new(Arc::new(key.clone()), hash))
                .await
                .map_err(|e| failure(b'C', &e.to_string()))?;
            if auth.success() {
                return Ok(handle);
            }
        }
        Err(failure(b'A', "the server refused each key"))
    };
    let handle = match tokio::time::timeout(o.handshake, work).await {
        Ok(result) => result?,
        Err(_) => return Err(failure(b'T', &format!("no session after {:?}", o.handshake))),
    };
    let key = seen.lock().unwrap().clone().unwrap_or_default();
    let new = !o.known.contains(&key);
    Ok((handle, [&[b'O', new as u8][..], key.as_bytes()].concat()))
}

/// The task of a session: it opens the session, and then tells Ruby
/// what happens to it, until it ends or Ruby closes its descriptor.
async fn run_session<S: Transport>(
    stream: impl Future<Output = Result<S, String>>,
    o: Options,
    ctl: Ctl,
    state: watch::Sender<State>,
    close: Arc<Notify>,
) {
    let seen = Arc::new(Mutex::new(None));
    let (events, mut happened) = mpsc::unbounded_channel();
    let opened = tokio::select! {
        opened = open(stream, &o, seen, events.clone()) => opened,
        () = ctl.ended() => Err(failure(b'C', "Ruby closed the session")),
        () = close.notified() => Err(failure(b'C', "Ruby closed the session")),
    };
    let handle = match opened {
        Ok((handle, msg)) => {
            let _ = ctl.send(&[&msg]).await;
            Arc::new(handle)
        }
        Err(msg) => {
            let _ = state.send(State::Dead(String::from_utf8_lossy(&msg[2..]).into_owned()));
            let _ = ctl.send(&[&msg]).await;
            return;
        }
    };
    let _ = state.send(State::Open(handle.clone()));
    let why = loop {
        tokio::select! {
            // Ruby sends nothing on this descriptor, so it reads as
            // ready only at its end.
            () = async { tokio::select! { () = ctl.ended() => (), () = close.notified() => () } } => {
                let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
                break "Ruby closed the session".to_string();
            }
            event = happened.recv() => match event {
                Some(Event::Announced(keys)) => {
                    let matched = keys.iter().any(|k| o.known.contains(&key_line(k)));
                    let fresh: Vec<PublicKey> = keys.into_iter().filter(|k| !o.known.contains(&key_line(k))).collect();
                    // The proof is had on a task of its own, as russh asks.
                    let (handle, events) = (handle.clone(), events.clone());
                    tokio::spawn(async move {
                        let keys = if !matched || fresh.is_empty() {
                            Vec::new()
                        } else if handle.hostkeys_prove(fresh.clone()).await.is_ok() {
                            fresh.iter().map(key_line).collect()
                        } else {
                            Vec::new()
                        };
                        let _ = events.send(Event::Proven { matched, keys });
                    });
                }
                Some(Event::Proven { matched, keys }) => {
                    let _ = ctl.send(&[&[b'H', matched as u8], keys.join("\n").as_bytes()]).await;
                }
                Some(Event::Ended(why)) => break why,
                None => break "the session has ended".to_string(),
            },
        }
    };
    let _ = state.send(State::Dead(why.clone()));
    let _ = ctl.send(&[b"D", why.as_bytes()]).await;
}

/// Copies as much of the text as fits into the buffer, with a NUL.
unsafe fn put(buf: *mut c_char, len: usize, s: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let mut n = s.len().min(len - 1);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    std::ptr::copy_nonoverlapping(s.as_ptr(), buf.cast::<u8>(), n);
    *buf.add(n) = 0;
}

unsafe fn text<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    CStr::from_ptr(p).to_str().ok()
}

/// Reads each private key of the text, which holds one or more in the
/// format of OpenSSH, one after another.
fn private_keys(text: &str) -> Result<Vec<PrivateKey>, String> {
    let mut keys = Vec::new();
    let mut block = String::new();
    for line in text.lines() {
        block.push_str(line);
        block.push('\n');
        if line.starts_with("-----END ") {
            keys.push(decode_secret_key(&block, None).map_err(|e| format!("a private key: {e}"))?);
            block.clear();
        }
    }
    if keys.is_empty() {
        return Err("no private key".into());
    }
    Ok(keys)
}

/// Reads the options of a session, as sps_open takes them.
unsafe fn options(
    user: *const c_char,
    keys: *const c_char,
    known: *const c_char,
    verify: c_int,
    handshake_ms: c_int,
    keepalive_s: c_int,
    keepalive_max: c_int,
) -> Result<Options, String> {
    let (Some(user), Some(keys), Some(known)) = (text(user), text(keys), text(known)) else {
        return Err("the user, the keys and the known keys are text".into());
    };
    let keys = private_keys(keys)?;
    Ok(Options {
        user: user.to_owned(),
        keys,
        known: known
            .lines()
            .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect(),
        verify: match verify {
            0 => Verify::Never,
            1 => Verify::AcceptNew,
            _ => Verify::Always,
        },
        handshake: Duration::from_millis(handshake_ms.max(1) as u64),
        keepalive: (keepalive_s > 0).then(|| Duration::from_secs(keepalive_s as u64)),
        keepalive_max: keepalive_max.max(0) as usize,
    })
}

/// Starts a session on a copy of `fd`, which is a connected stream
/// socket, so the caller may close `fd` at once. `keys` holds the private
/// keys, `known` the known host keys a line each, and `verify` is 0 to
/// take any host key, 1 to take a new one if none is known, and 2 to take
/// only one that is known. The handshake and the authentication take no
/// more than `handshake_ms`. A keepalive goes every `keepalive_s` seconds
/// that the server is quiet, if that is not 0, and the session ends when
/// `keepalive_max` of them have no answer.
///
/// Returns the session's descriptor, and puts the session in `*out`,
/// which sps_release frees. With a `hub`, the session tells the hub
/// instead, and the number returned is the session's number there. Returns -1, with the reason in `err`, if
/// it cannot start. It does not wait for the server.
#[no_mangle]
pub unsafe extern "C" fn sps_open(
    fd: c_int,
    user: *const c_char,
    keys: *const c_char,
    known: *const c_char,
    verify: c_int,
    handshake_ms: c_int,
    keepalive_s: c_int,
    keepalive_max: c_int,
    hub: *const Hub,
    out: *mut *const Session,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let options = match options(user, keys, known, verify, handshake_ms, keepalive_s, keepalive_max) {
        Ok(o) => o,
        Err(e) => {
            put(err, errlen, &e);
            return -1;
        }
    };
    let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
    if copy < 0 {
        put(err, errlen, &io::Error::last_os_error().to_string());
        return -1;
    }
    let copy = OwnedFd::from_raw_fd(copy);
    let _guard = runtime().enter();
    let stream = (|| {
        let std = StdUnixStream::from(copy);
        std.set_nonblocking(true)?;
        UnixStream::from_std(std)
    })();
    match stream {
        Ok(stream) => start(async move { Ok(stream) }, options, hub, out, err, errlen),
        Err(e) => {
            put(err, errlen, &e.to_string());
            -1
        }
    }
}

/// Starts the task of a session over the stream that `stream` gives,
/// and returns as sps_open does.
unsafe fn start<S: Transport>(
    stream: impl Future<Output = Result<S, String>> + Send + 'static,
    options: Options,
    hub: *const Hub,
    out: *mut *const Session,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let _guard = runtime().enter();
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let started = (|| {
        if hub.is_null() {
            let (ours, theirs) = seqpacket_pair()?;
            Ok::<_, io::Error>((Ctl::Own(Seq::new(ours)?), theirs.into_raw_fd()))
        } else {
            let id = NEXT.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff;
            Ok((Ctl::Hub((*hub).0.clone(), id.to_be_bytes()), id as c_int))
        }
    })();
    match started {
        Ok((ctl, returned)) => {
            let (state, watching) = watch::channel(State::Opening);
            let close = Arc::new(Notify::new());
            runtime().spawn(run_session(stream, options, ctl, state, close.clone()));
            *out = Arc::into_raw(Arc::new(Session { state: watching, close }));
            returned
        }
        Err(e) => {
            put(err, errlen, &e.to_string());
            -1
        }
    }
}

/// What a session runs over.
pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Transport for T {}

/// A connection of a tunnel, through a pair in memory, as tokio reads
/// and writes it.
struct Tunneled(mem::Stream);

impl AsyncRead for Tunneled {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let room = buf.initialize_unfilled();
        match self.0.poll_read(cx, room) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Tunneled {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.shutdown();
        Poll::Ready(Ok(()))
    }
}

/// Opens a session to `port` of `addr` through the tunnel `tunnel`
/// (from sp_open), with no descriptor between the tunnel and the client.
/// The rest is as sps_open has it. The tunnel's status, as sp_connect
/// gives it, comes first: a session whose connection the tunnel could
/// not make fails as one whose server did not answer.
///
/// # Safety
/// `tunnel` came from sp_open, and is open. The text arguments are C
/// strings, and `out` and `err` are as sps_open has them.
#[no_mangle]
pub unsafe extern "C" fn sps_open_tunnel(
    tunnel: *mut std::ffi::c_void,
    addr: *const c_char,
    port: c_int,
    user: *const c_char,
    keys: *const c_char,
    known: *const c_char,
    verify: c_int,
    handshake_ms: c_int,
    keepalive_s: c_int,
    keepalive_max: c_int,
    hub: *const Hub,
    out: *mut *const Session,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let options = match options(user, keys, known, verify, handshake_ms, keepalive_s, keepalive_max) {
        Ok(o) => o,
        Err(e) => {
            put(err, errlen, &e);
            return -1;
        }
    };
    let addr = text(addr).and_then(|a| a.parse().ok());
    let port = u16::try_from(port).ok().filter(|p| *p != 0);
    let (Some(addr), Some(port)) = (addr, port) else {
        put(err, errlen, "the address is not an IP address, or the port not a port");
        return -1;
    };
    let stream = match (*tunnel.cast::<crate::Handle>()).connect_mem(addr, port) {
        Ok(stream) => Tunneled(stream),
        Err(errno) => {
            put(err, errlen, &io::Error::from_raw_os_error(errno).to_string());
            return -1;
        }
    };
    let connected = async move {
        let mut stream = stream;
        match stream.read_u8().await {
            Ok(0) => Ok(stream),
            Ok(code) => Err(format!("the tunnel could not connect (status {code})")),
            Err(e) => Err(format!("the tunnel could not connect: {e}")),
        }
    };
    start(connected, options, hub, out, err, errlen)
}

/// Ends a session, as closing its descriptor does. It is how a session
/// on a hub is ended.
#[no_mangle]
pub unsafe extern "C" fn sps_close(session: *const Session) {
    (*session).close.notify_one();
}

/// Makes a hub, which many sessions can tell what happens to them, so
/// that each session has no descriptor of its own. Returns the hub's
/// descriptor, and puts the hub in `*out`, which sps_hub_release frees.
/// Returns -1, with the reason in `err`, if it cannot.
#[no_mangle]
pub unsafe extern "C" fn sps_hub(out: *mut *const Hub, err: *mut c_char, errlen: usize) -> c_int {
    let _guard = runtime().enter();
    match seqpacket_pair().and_then(|(ours, theirs)| Ok((Seq::new(ours)?, theirs))) {
        Ok((seq, theirs)) => {
            *out = Arc::into_raw(Arc::new(Hub(Arc::new(seq))));
            theirs.into_raw_fd()
        }
        Err(e) => {
            put(err, errlen, &e.to_string());
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sps_hub_release(hub: *const Hub) {
    drop(Arc::from_raw(hub));
}

/// Frees what Ruby holds of a session. The session goes on until its
/// descriptor is closed.
#[no_mangle]
pub unsafe extern "C" fn sps_release(session: *const Session) {
    drop(Arc::from_raw(session));
}

fn signal_name(sig: &Sig) -> String {
    match sig {
        Sig::Custom(name) => name.clone(),
        other => format!("{other:?}"),
    }
}

/// The task of a command.
async fn run_exec(session: Arc<Session>, command: String, seq: Seq) {
    let started = async {
        let handle = session.handle().await?;
        let channel = handle.channel_open_session().await.map_err(|e| e.to_string())?;
        channel.exec(true, command).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(channel)
    };
    // What Ruby writes before the command starts waits in the
    // descriptor. Ruby may give up first, as a deadline does.
    let channel = tokio::select! {
        started = started => match started {
            Ok(channel) => channel,
            Err(e) => {
                let _ = seq.send(&[b"E", e.as_bytes()]).await;
                return;
            }
        },
        () = seq.closed() => return,
    };
    if seq.send(&[b"S"]).await.is_err() {
        let _ = channel.close().await;
        return;
    }
    let (mut from, to) = channel.split();
    let mut input = vec![0u8; 32 << 10];
    let mut input_ended = false;
    let closed = seq.closed();
    tokio::pin!(closed);
    loop {
        tokio::select! {
            msg = from.wait() => {
                let sent = match msg {
                    Some(ChannelMsg::Data { data }) => seq.send(&[b"1", &data]).await,
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => seq.send(&[b"2", &data]).await,
                    Some(ChannelMsg::ExitStatus { exit_status }) => seq.send(&[b"X", &exit_status.to_be_bytes()]).await,
                    Some(ChannelMsg::ExitSignal { signal_name: sig, .. }) => {
                        seq.send(&[b"G", signal_name(&sig).as_bytes()]).await
                    }
                    Some(_) => Ok(()),
                    None => break,
                };
                // Ruby has closed its end: the channel goes, as Net::SSH's
                // close of a channel at a deadline does.
                if sent.is_err() {
                    let _ = to.close().await;
                    return;
                }
            }
            // Ruby has closed its end: the channel goes, as Net::SSH's
            // close of a channel at a deadline does.
            () = &mut closed => {
                let _ = to.close().await;
                return;
            }
            got = seq.recv(&mut input), if !input_ended => match got {
                Ok(0) | Err(_) => {
                    input_ended = true;
                    let _ = to.eof().await;
                }
                Ok(n) => {
                    if to.data(&input[..n]).await.is_err() {
                        input_ended = true;
                    }
                }
            },
        }
    }
}

/// Runs a command on a channel of its own. Returns the command's
/// descriptor, or -1 with the reason in `err`. It does not wait for the
/// server, nor for the session to open.
#[no_mangle]
pub unsafe extern "C" fn sps_exec(
    session: *const Session,
    command: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let Some(command) = text(command) else {
        put(err, errlen, "the command is text");
        return -1;
    };
    Arc::increment_strong_count(session);
    let session = Arc::from_raw(session);
    let _guard = runtime().enter();
    let made = seqpacket_pair().and_then(|(ours, theirs)| Ok((Seq::new(ours)?, theirs)));
    match made {
        Ok((seq, theirs)) => {
            runtime().spawn(run_exec(session, command.to_owned(), seq));
            theirs.into_raw_fd()
        }
        Err(e) => {
            put(err, errlen, &e.to_string());
            -1
        }
    }
}

/// Opens a channel to a TCP port, or to a Unix socket if `path` is
/// given, as the server reaches it, and carries one stream over it.
async fn forward(
    session: Arc<Session>,
    host: String,
    port: u32,
    path: Option<String>,
    mut ours: UnixStream,
    tell: bool,
) {
    use tokio::io::AsyncWriteExt;
    let opened = async {
        let handle = session.handle().await?;
        match path {
            Some(path) => handle.channel_open_direct_streamlocal(path).await,
            None => handle.channel_open_direct_tcpip(host, port, "127.0.0.1", 0).await,
        }
        .map_err(|e| e.to_string())
    };
    match opened.await {
        Ok(channel) => {
            if tell && ours.write_all(&[0]).await.is_err() {
                return;
            }
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut ours, &mut stream).await;
        }
        Err(e) => {
            if tell {
                let _ = ours.write_all(&[1]).await;
                let _ = ours.write_all(e.as_bytes()).await;
            }
        }
    }
}

unsafe fn forward_args(host: *const c_char, path: *const c_char) -> Option<(String, Option<String>)> {
    let host = if host.is_null() { String::new() } else { text(host)?.to_owned() };
    let path = if path.is_null() { None } else { Some(text(path)?.to_owned()) };
    Some((host, path))
}

/// Forwards one stream, and returns its descriptor, or -1 with the
/// reason in `err`. Its first byte says whether the server opened the
/// channel. It does not wait for the server.
#[no_mangle]
pub unsafe extern "C" fn sps_forward(
    session: *const Session,
    host: *const c_char,
    port: c_int,
    path: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let Some((host, path)) = forward_args(host, path) else {
        put(err, errlen, "the host and the path are text");
        return -1;
    };
    Arc::increment_strong_count(session);
    let session = Arc::from_raw(session);
    let _guard = runtime().enter();
    let made = StdUnixStream::pair().and_then(|(ours, theirs)| {
        ours.set_nonblocking(true)?;
        Ok((UnixStream::from_std(ours)?, theirs))
    });
    match made {
        Ok((ours, theirs)) => {
            runtime().spawn(forward(session, host, port as u32, path, ours, true));
            theirs.into_raw_fd()
        }
        Err(e) => {
            put(err, errlen, &e.to_string());
            -1
        }
    }
}

/// Listens on the Unix socket at `listen`, and forwards each connection
/// that it accepts, as sps_forward does, with no work in Ruby. This is
/// what Net::SSH's forward.local does, which needs Ruby to run the
/// session's event loop while the forward is used. Returns a descriptor
/// that Ruby closes to stop, or -1 with the reason in `err`.
#[no_mangle]
pub unsafe extern "C" fn sps_forward_listen(
    session: *const Session,
    listen: *const c_char,
    host: *const c_char,
    port: c_int,
    path: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let (Some(listen), Some((host, path))) = (text(listen), forward_args(host, path)) else {
        put(err, errlen, "the paths and the host are text");
        return -1;
    };
    Arc::increment_strong_count(session);
    let session = Arc::from_raw(session);
    let _guard = runtime().enter();
    let made = (|| {
        let _ = std::fs::remove_file(listen);
        let listener = UnixListener::bind(listen)?;
        let (ours, theirs) = seqpacket_pair()?;
        Ok::<_, io::Error>((listener, Seq::new(ours)?, theirs))
    })();
    let (listener, ctl, theirs) = match made {
        Ok(made) => made,
        Err(e) => {
            put(err, errlen, &e.to_string());
            return -1;
        }
    };
    let listen = listen.to_owned();
    runtime().spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(forward(session.clone(), host.clone(), port as u32, path.clone(), stream, false));
                    }
                    Err(_) => break,
                },
                _ = ctl.ended() => break,
            }
        }
        let _ = std::fs::remove_file(&listen);
    });
    theirs.into_raw_fd()
}

/// Says how many tasks the runtime has alive, for a benchmark.
#[no_mangle]
pub extern "C" fn sps_tasks() -> c_int {
    runtime().metrics().num_alive_tasks() as c_int
}
