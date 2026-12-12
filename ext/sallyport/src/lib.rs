//! sallyport: WireGuard and TCP in user space, behind a C ABI small
//! enough to bind by hand.
//!
//! No call here waits for a connection to be made. A connection is a
//! descriptor that is returned at once, and whether it was established
//! arrives on it, as its first byte. So the caller waits in its own I/O,
//! where it waits for everything else and can be interrupted.

/// Marks the place where a step of the model wake begins, by the place
/// that the model gives the thread there, and names what the thread has
/// there that holds descriptors. A test can stop a thread at it, as
/// seam.rs says. In any other build it is nothing.
#[cfg(test)]
macro_rules! seam {
    ($name:literal $(, $has:expr)*) => {
        crate::seam::at($name, &[$(&$has),*])
    };
}
#[cfg(not(test))]
macro_rules! seam {
    ($name:literal $(, $has:expr)*) => {};
}

mod config;
mod conn;
mod ctl;
mod engine;
mod isn;
mod keys;
mod packet;
mod pair;
mod peers;
#[cfg(test)]
mod seam;
mod sock;
mod sys;
mod tcp;
#[cfg(test)]
mod tlc;

use engine::{Cmd, Engine, Knobs, Of, Shared};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::net::IpAddr;
use std::os::fd::{IntoRawFd, OwnedFd, RawFd};
use std::panic::catch_unwind;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::JoinHandle;

pub struct Handle {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    /// The UDP port, which the system chose if the configuration named
    /// none.
    port: u16,
}

// TLA-wake> \* Handle::pair. The lock makes the test of `dead` and the push one step.
// TLA-wake> \* A caller that is refused drops both ends of its pair.
// TLA-wake> CPushTo(r, c) == When(r.cpc[c] = "push",
// TLA-wake>                       IF r.dead THEN [r EXCEPT !.fd[c] = "closed", !.cpc[c] = "return"]
// TLA-wake>                       ELSE [r EXCEPT !.cmds = @ \cup {c}, !.fd[c] = "queued", !.cpc[c] = "wake"])
// TLA-wake> CPush(c) == s' \in CPushTo(s, c)
// TLA-wake> \* The wake comes after the lock is let go. The thread may have taken the
// TLA-wake> \* command by then, and may even have ended.
// TLA-wake> CWakeTo(r, c) == When(r.cpc[c] = "wake", Woke([r EXCEPT !.cpc[c] = "return"]))
// TLA-wake> CWake(c) == s' \in CWakeTo(s, c)
impl Handle {
    /// Makes a socket pair, queues the command that carries our end of
    /// it for the tunnel's thread, and returns Ruby's end. An error is an
    /// errno, which is ENETDOWN if the thread has ended and the system's
    /// error if the system refused the pair.
    fn pair(&self, kind: c_int, cmd: impl FnOnce(OwnedFd) -> Cmd) -> Result<RawFd, c_int> {
        let (ours, theirs) = sys::socketpair(kind).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        seam!("push", ours, theirs);
        let mut cmds = self.shared.cmds.lock().unwrap_or_else(|e| e.into_inner());
        if self.shared.dead.load(Ordering::Acquire) {
            return Err(libc::ENETDOWN);
        }
        cmds.push(cmd(ours));
        drop(cmds);
        seam!("wake");
        self.shared.wake();
        Ok(theirs.into_raw_fd())
    }
}

/// Copies as much of the text as fits into the buffer, in whole
/// characters, and ends it with a NUL.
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

/// Starts a tunnel. A failure is an errno and a few words to go with it:
/// what config::Fault says for a configuration that gives no tunnel,
/// EINVAL and the fault for a fault in the knobs, or the system's error
/// and what it refused.
fn open(conf: &str, debug: &str) -> Result<Handle, (c_int, String)> {
    let fault = |e: String| (libc::EINVAL, e);
    let refused = |what: &str, e: std::io::Error| (e.raw_os_error().unwrap_or(libc::EIO), what.to_string());
    let cfg = config::parse(conf).map_err(|fault| (fault.code, fault.text))?;
    let knobs = Knobs::parse(debug).map_err(fault)?;
    let what = match cfg.listen_port {
        0 => "a UDP socket".to_string(),
        port => format!("UDP port {port}"),
    };
    let udp = sys::udp_socket(cfg.listen_port).map_err(|e| refused(&what, e))?;
    let port = udp.0.local_addr().map_err(|e| refused(&what, e))?.port();
    let wake = sys::eventfd().map_err(|e| refused("an eventfd", e))?;
    let set = sys::epoll().map_err(|e| refused("an epoll set", e))?;
    let (engine, shared) = Engine::new(&cfg, knobs, udp, wake, set).map_err(fault)?;
    // The thread takes no signal. A handler that the program has set is
    // written for the program's threads, and the handlers of Ruby are
    // for threads that Ruby made.
    let thread =
        sys::with_signals_blocked(|| std::thread::Builder::new().name("sallyport".into()).spawn(move || engine.run()));
    Ok(Handle { shared, thread: Some(thread.map_err(|e| refused("a thread", e))?), port })
}

/// Returns the library's version, which the gem checks against its own.
#[no_mangle]
pub extern "C" fn sp_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Starts a tunnel from a configuration in wg-quick's format, and returns
/// a handle to it. `debug` is NULL, or the knobs that engine.rs lists. If
/// the tunnel cannot be started, returns NULL, sets errno and writes the
/// reason into `err`. errno is EINVAL for a fault in the configuration or
/// in the knobs. It is EAI_AGAIN of getaddrinfo(3), which no errno is,
/// for the host name of an endpoint that the resolver could not look up
/// for now.
///
/// # Safety
/// `conf` is a C string, and `debug` is one or NULL. `err` has room for
/// `errlen` bytes.
#[no_mangle]
pub unsafe extern "C" fn sp_open(
    conf: *const c_char,
    debug: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> *mut c_void {
    let conf = if conf.is_null() {
        Err("the configuration is NULL")
    } else {
        text(conf).ok_or("the configuration is not UTF-8")
    };
    let debug = if debug.is_null() { Ok("") } else { text(debug).ok_or("the debug text is not UTF-8") };
    let opened = catch_unwind(|| match (conf, debug) {
        (Ok(conf), Ok(debug)) => open(conf, debug),
        (Err(fault), _) | (_, Err(fault)) => Err((libc::EINVAL, fault.into())),
    });
    let (errno, reason) = match opened {
        Ok(Ok(handle)) => return Box::into_raw(Box::new(handle)).cast(),
        Ok(Err(failure)) => failure,
        Err(_) => (libc::EIO, "the library panicked".into()),
    };
    put(err, errlen, &reason);
    *libc::__errno_location() = errno;
    std::ptr::null_mut()
}

// TLA-wake> \* sp_close tells the thread to stop, wakes it and waits for it to end.
// TLA-wake> KStopTo(r) == When(r.kpc = "stop", [r EXCEPT !.stop = TRUE, !.kpc = "wake"])
// TLA-wake> KStop == s' \in KStopTo(s)
// TLA-wake> KWakeTo(r) == When(r.kpc = "wake", Woke([r EXCEPT !.kpc = "join"]))
// TLA-wake> KWake == s' \in KWakeTo(s)
// TLA-wake> KJoinTo(r) == When(r.kpc = "join" /\ r.epc = "done", [r EXCEPT !.kpc = "free"])
// TLA-wake> KJoin == s' \in KJoinTo(s)
// TLA-wake> \* The handle is then dropped, and the eventfd is closed with it. Only
// TLA-wake> \* this thread knows that nothing is left to use the eventfd.
// TLA-wake> KFreeTo(r) == When(r.kpc = "free", [r EXCEPT !.open = FALSE, !.freed = TRUE, !.kpc = "return"])
// TLA-wake> KFree == s' \in KFreeTo(s)
/// Stops a tunnel. Its listeners stop at once. Each connection is ended
/// as if its descriptor had been closed: what was written to it is sent,
/// and then the end of the stream, and a write to it fails from then on.
/// The call waits for that for up to `linger_ms` milliseconds, and a
/// connection that has not ended by then is reset. Every descriptor of
/// the tunnel then reaches end of file.
///
/// # Safety
/// `h` came from sp_open, and is not used again.
#[no_mangle]
pub unsafe extern "C" fn sp_close(h: *mut c_void, linger_ms: c_int) {
    if h.is_null() {
        return;
    }
    let mut h = Box::from_raw(h.cast::<Handle>());
    h.shared.linger.store(linger_ms.max(0) as u32, Ordering::Release);
    seam!("stop");
    h.shared.stop.store(true, Ordering::Release);
    seam!("wake");
    h.shared.wake();
    seam!("join");
    if let Some(thread) = h.thread.take() {
        let _ = thread.join();
    }
    seam!("free");
    // The eventfd is closed here, as the handle is dropped. The thread
    // has ended, and nothing else can write to the eventfd or wait on it.
    drop(h);
}

/// Begins a TCP connection through the tunnel, and returns a descriptor
/// for it at once. The first byte read from the descriptor is a status.
/// It is 0 once the connection is established, and the connection's
/// stream follows it. Otherwise it is 1 for refused, 2 for an attempt
/// that the peer has not answered in two minutes, 3 for an address that
/// no peer takes or that no peer can have, or 4 for no local port left,
/// and the stream ends. No peer can have an address of the tunnel, or a
/// loopback, multicast, broadcast or unspecified address.
/// Closing the descriptor before the status arrives abandons the attempt.
///
/// Returns -1 and sets errno if no connection was begun: EINVAL if `addr`
/// is not an IP address or `port` not a port, ENETDOWN if the tunnel's
/// thread has ended, or the system's error.
///
/// # Safety
/// `h` came from sp_open, and `addr` is a C string.
#[no_mangle]
pub unsafe extern "C" fn sp_connect(h: *mut c_void, addr: *const c_char, port: c_int) -> c_int {
    let h = &*h.cast::<Handle>();
    let addr = text(addr).and_then(|addr| addr.parse::<IpAddr>().ok());
    let port = u16::try_from(port).ok().filter(|port| *port != 0);
    let begun = match (addr, port) {
        (Some(addr), Some(port)) => h.pair(libc::SOCK_STREAM, |fd| Cmd::Connect { fd, addr, port }),
        _ => Err(libc::EINVAL),
    };
    begun.unwrap_or_else(|errno| {
        *libc::__errno_location() = errno;
        -1
    })
}

/// Listens on a TCP port of the tunnel's addresses, and returns a
/// descriptor for the listener at once. The descriptor is a socket that
/// keeps messages apart (SOCK_SEQPACKET). Its first message is a status
/// of one byte: 0 if the tunnel now listens on the port, or 5 if it
/// listened there already, and then the stream ends. After the status,
/// each connection arrives as a message "ADDRESS PORT", which names the
/// peer and carries the connection's descriptor (SCM_RIGHTS). The caller
/// answers each with a message of one byte, and at most `backlog`
/// connections wait for their answers. A backlog of less than 1 is taken
/// as 1, and one of more than 128 as 128. Closing the descriptor stops
/// the listening.
///
/// Returns -1 and sets errno if nothing was begun: EINVAL if `port` is
/// not a port, and otherwise as sp_connect does.
///
/// # Safety
/// `h` came from sp_open.
#[no_mangle]
pub unsafe extern "C" fn sp_listen(h: *mut c_void, port: c_int, backlog: c_int) -> c_int {
    let h = &*h.cast::<Handle>();
    let backlog = (backlog.max(1) as usize).min(ctl::MAX_BACKLOG);
    let begun = match u16::try_from(port).ok().filter(|port| *port != 0) {
        Some(port) => h.pair(libc::SOCK_SEQPACKET, |fd| Cmd::Listen { fd, port, backlog }),
        None => Err(libc::EINVAL),
    };
    begun.unwrap_or_else(|errno| {
        *libc::__errno_location() = errno;
        -1
    })
}

/// Asks the tunnel's thread to tell something of the tunnel, and returns
/// a descriptor for the answer at once. The thread writes the answer on
/// the descriptor from the next turn of its loop: a status of one byte,
/// which is 0, the length of a text in four bytes, the most significant
/// first, and then the text. The stream then ends. A stream that ends
/// before that is the stream of a thread which ended before it had
/// answered: the tunnel was closed, or the thread failed.
///
/// Returns -1 and sets errno if nothing was begun, as sp_connect does.
unsafe fn tell(h: *mut c_void, of: Of) -> c_int {
    let h = &*h.cast::<Handle>();
    h.pair(libc::SOCK_STREAM, |fd| Cmd::Tell { fd, of }).unwrap_or_else(|errno| {
        *libc::__errno_location() = errno;
        -1
    })
}

/// Asks for a description of the tunnel, for a person to read: what the
/// tunnel has counted, then a line for each peer as sp_stats gives it,
/// then two lines for each connection. The answer comes as `tell` says.
///
/// # Safety
/// `h` came from sp_open.
#[no_mangle]
pub unsafe extern "C" fn sp_dump(h: *mut c_void) -> c_int {
    tell(h, Of::Tunnel)
}

/// Asks for the state of the peers, as Peers::stats gives it. The answer
/// comes as `tell` says.
///
/// # Safety
/// `h` came from sp_open.
#[no_mangle]
pub unsafe extern "C" fn sp_stats(h: *mut c_void) -> c_int {
    tell(h, Of::Peers)
}

/// Asks how many connections the tunnel has: those that it is making,
/// and those that are made and have not ended. The answer comes as `tell`
/// says, and its text is the number in decimal.
///
/// # Safety
/// `h` came from sp_open.
#[no_mangle]
pub unsafe extern "C" fn sp_connections(h: *mut c_void) -> c_int {
    tell(h, Of::Connections)
}

/// Returns the tunnel's UDP port.
///
/// # Safety
/// `h` came from sp_open.
#[no_mangle]
pub unsafe extern "C" fn sp_port(h: *mut c_void) -> c_int {
    let h = &*h.cast::<Handle>();
    h.port.into()
}

/// Writes a new private key, in base64, into 45 bytes. Returns 0, or -1
/// if the system gave no random bytes.
///
/// # Safety
/// `out` has room for 45 bytes.
#[no_mangle]
pub unsafe extern "C" fn sp_private_key(out: *mut c_char) -> c_int {
    let Ok(key) = catch_unwind(keys::generate) else { return -1 };
    put(out, 45, &keys::encode(&key));
    0
}

/// Writes the public key of a private key, both in base64, into 45 bytes.
/// Returns 0, or -1 if `private` is not a key.
///
/// # Safety
/// `private` is a C string, and `out` has room for 45 bytes.
#[no_mangle]
pub unsafe extern "C" fn sp_public_key(private: *const c_char, out: *mut c_char) -> c_int {
    let Some(private) = text(private).and_then(|t| keys::decode(t).ok()) else { return -1 };
    put(out, 45, &keys::encode(&keys::public(&private)));
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::ptr;

    /// Calls sp_open on a configuration and a debug text, each a C string
    /// or NULL, which give no tunnel. Returns errno and the reason.
    fn refused(conf: Option<&[u8]>, debug: Option<&[u8]>) -> (c_int, String) {
        let [conf, debug] = [conf, debug].map(|text| text.map(|text| CString::new(text).unwrap()));
        let pointer = |text: &Option<CString>| text.as_ref().map_or(ptr::null(), |text| text.as_ptr());
        let mut err = [0 as c_char; 256];
        let handle = unsafe { sp_open(pointer(&conf), pointer(&debug), err.as_mut_ptr(), err.len()) };
        assert!(handle.is_null());
        let errno = unsafe { *libc::__errno_location() };
        (errno, unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap().to_string())
    }

    /// sp_open names what it refuses: a configuration that is NULL, one
    /// that is not UTF-8, or a debug text that is not UTF-8.
    #[test]
    fn the_reason_names_what_is_refused() {
        let conf = format!("[Interface]\nPrivateKey = {}\nAddress = 10.9.0.1", keys::encode(&keys::generate()));
        assert!(config::parse(&conf).is_ok());
        let reason = |text: &str| (libc::EINVAL, text.to_string());
        assert_eq!(refused(None, None), reason("the configuration is NULL"));
        assert_eq!(refused(Some(b"[Interface]\n# \xff"), None), reason("the configuration is not UTF-8"));
        assert_eq!(refused(Some(conf.as_bytes()), Some(b"trace=\xff")), reason("the debug text is not UTF-8"));
    }
}
