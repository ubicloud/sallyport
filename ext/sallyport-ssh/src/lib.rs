//! sallyport-ssh: an SSH client in Rust, for a connection that sallyport
//! made, behind a C ABI that Ruby binds with Fiddle.
//!
//! This is an experiment, to compare with Net::SSH. It is russh on a
//! runtime of tokio that the library starts once. The SSH protocol and
//! its cryptography are done on the runtime's threads, so Ruby's thread
//! holds the GVL only while it moves plain bytes.
//!
//! A session takes a copy of a descriptor, which is Ruby's end of a
//! connection of sallyport, or any other stream socket. A command is a
//! socket pair, as a connection of sallyport is: Ruby holds one end, and
//! writes the command's input to it and reads its output from it. The
//! output carries the standard output and the standard error together,
//! as Net::SSH's exec! does. The command's exit status is had with a call
//! that waits for it.
//!
//! Every call that waits for the server releases the GVL in Ruby, so it
//! must not touch Ruby. No call here checks the server's host key: that
//! is for a version that is more than an experiment.

use russh::client::{self, Handle};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::{cipher, ChannelMsg, Disconnect, Preferred};
use std::borrow::Cow;
use std::ffi::{c_char, c_int, CStr};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::{Arc, OnceLock};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        // SALLYPORT_SSH_THREADS sets the runtime's threads, which is two
        // by default: one for each direction of a busy session.
        let threads = std::env::var("SALLYPORT_SSH_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(2);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .thread_name("sallyport-ssh")
            .enable_all()
            .build()
            .expect("a runtime")
    })
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

pub struct Session {
    handle: Handle<Client>,
    cipher: String,
}

pub struct Exec {
    status: oneshot::Receiver<c_int>,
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

async fn open(fd: OwnedFd, user: String, key: String) -> Result<Session, String> {
    let key = load_secret_key(&key, None).map_err(|e| format!("key: {e}"))?;
    let std = StdUnixStream::from(fd);
    std.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stream = UnixStream::from_std(std).map_err(|e| e.to_string())?;
    let config = client::Config {
        preferred: Preferred { cipher: ciphers(), ..Default::default() },
        // Net::SSH grants a window of 2 MiB, and so does this.
        window_size: 2 << 20,
        ..Default::default()
    };
    let mut handle = client::connect_stream(Arc::new(config), stream, Client).await.map_err(|e| e.to_string())?;
    let hash = handle.best_supported_rsa_hash().await.map_err(|e| e.to_string())?.flatten();
    let auth = handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await
        .map_err(|e| e.to_string())?;
    if !auth.success() {
        return Err("the server refused the key".into());
    }
    let cipher = std::env::var("SALLYPORT_SSH_CIPHER").unwrap_or_else(|_| "russh's order".into());
    Ok(Session { handle, cipher })
}

/// Starts a session on a copy of `fd`, and authenticates as `user` with
/// the private key at `key`. Waits for the server. Returns NULL, with
/// the reason in `err`, if it fails.
#[no_mangle]
pub unsafe extern "C" fn sps_open(
    fd: c_int,
    user: *const c_char,
    key: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> *mut Session {
    let (Some(user), Some(key)) = (text(user), text(key)) else {
        put(err, errlen, "the user and the key are text");
        return std::ptr::null_mut();
    };
    let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
    if copy < 0 {
        put(err, errlen, &std::io::Error::last_os_error().to_string());
        return std::ptr::null_mut();
    }
    let fd = OwnedFd::from_raw_fd(copy);
    let (user, key) = (user.to_owned(), key.to_owned());
    match runtime().block_on(async move { tokio::spawn(open(fd, user, key)).await }) {
        Ok(Ok(session)) => Box::into_raw(Box::new(session)),
        Ok(Err(e)) => {
            put(err, errlen, &e);
            std::ptr::null_mut()
        }
        Err(e) => {
            put(err, errlen, &e.to_string());
            std::ptr::null_mut()
        }
    }
}

/// Says what the session offered of ciphers.
#[no_mangle]
pub unsafe extern "C" fn sps_describe(session: *const Session, buf: *mut c_char, len: usize) {
    put(buf, len, &format!("russh 0.66, cipher {}", (*session).cipher));
}

/// Ends the session and frees it. Waits for the server's goodbye no
/// more than it takes to send ours.
#[no_mangle]
pub unsafe extern "C" fn sps_close(session: *mut Session) {
    let session = Box::from_raw(session);
    runtime().block_on(async move {
        let _ = session.handle.disconnect(Disconnect::ByApplication, "", "en").await;
    });
}

/// Runs a command on a channel of its own. Puts Ruby's end of the
/// command's socket pair in `*fd`, and returns the handle for the exit
/// status, or NULL with the reason in `err`. Waits until the server has
/// opened the channel and taken the command.
#[no_mangle]
pub unsafe extern "C" fn sps_exec(
    session: *const Session,
    command: *const c_char,
    fd: *mut c_int,
    err: *mut c_char,
    errlen: usize,
) -> *mut Exec {
    let Some(command) = text(command) else {
        put(err, errlen, "the command is text");
        return std::ptr::null_mut();
    };
    let (ours, theirs) = match StdUnixStream::pair() {
        Ok(pair) => pair,
        Err(e) => {
            put(err, errlen, &e.to_string());
            return std::ptr::null_mut();
        }
    };
    let handle = &(*session).handle;
    let command = command.to_owned();
    let started = runtime().block_on(async move {
        let channel = handle.channel_open_session().await.map_err(|e| e.to_string())?;
        channel.exec(true, command).await.map_err(|e| e.to_string())?;
        ours.set_nonblocking(true).map_err(|e| e.to_string())?;
        let ours = UnixStream::from_std(ours).map_err(|e| e.to_string())?;
        let (status, wait) = oneshot::channel();
        let (mut read_half, write_half) = channel.split();
        let (from_ruby, mut to_ruby) = ours.into_split();
        // Ruby's input goes to the command, until Ruby shuts its end
        // for writing or closes it.
        tokio::spawn(async move {
            if write_half.data(from_ruby).await.is_ok() {
                let _ = write_half.eof().await;
            }
        });
        // The command's output goes to Ruby, and then its status.
        tokio::spawn(async move {
            let mut code = -1;
            while let Some(msg) = read_half.wait().await {
                match msg {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        if to_ruby.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = exit_status as c_int,
                    ChannelMsg::Eof => {
                        let _ = to_ruby.shutdown().await;
                    }
                    _ => {}
                }
            }
            drop(to_ruby);
            let _ = status.send(code);
        });
        Ok::<_, String>(wait)
    });
    match started {
        Ok(status) => {
            *fd = theirs.into_raw_fd();
            Box::into_raw(Box::new(Exec { status }))
        }
        Err(e) => {
            put(err, errlen, &e);
            std::ptr::null_mut()
        }
    }
}

/// Waits for the command to end, frees its handle, and returns its exit
/// status, or -1 if it had none.
#[no_mangle]
pub unsafe extern "C" fn sps_wait(exec: *mut Exec) -> c_int {
    let exec = Box::from_raw(exec);
    runtime().block_on(exec.status).unwrap_or(-1)
}
