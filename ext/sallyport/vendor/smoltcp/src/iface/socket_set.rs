use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};
use crate::time::Instant;

#[cfg(feature = "alloc")]
use alloc::collections::BTreeSet;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// A socket that the caller expects the next TCP segment to be for.
    /// Ingress tries it first, and searches the rest only if it does not
    /// accept the segment. Taken by the next segment.
    hint: Option<SocketHandle>,
    /// With an index, egress visits only the sockets that something
    /// touched and those whose time has come, and poll_at reads the
    /// first time. Without one, each visits every socket.
    #[cfg(feature = "alloc")]
    index: Option<Index>,
}

/// What egress needs to know to pass over no more sockets than can have
/// something to send. A socket's poll_at changes only when its socket
/// changes: a segment arrives for it, the caller uses it (`get_mut`), or
/// egress sends from it. So each socket that egress visits has its time
/// kept, and a socket that the rest touch is visited at the next egress.
#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
struct Index {
    touched: Vec<usize>,
    is_touched: Vec<bool>,
    /// The time that each slot's socket is next due, as of its last
    /// egress: an entry of `times`. None if it waits for a segment.
    at: Vec<Option<Instant>>,
    times: BTreeSet<(Instant, usize)>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            hint: None,
            #[cfg(feature = "alloc")]
            index: None,
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        let socket = socket.upcast();

        let handle = 'put: {
            for (index, slot) in self.sockets.iter_mut().enumerate() {
                if slot.inner.is_none() {
                    break 'put put(index, slot, socket);
                }
            }

            match &mut self.sockets {
                ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
                #[cfg(feature = "alloc")]
                ManagedSlice::Owned(sockets) => {
                    sockets.push(SocketStorage { inner: None });
                    let index = sockets.len() - 1;
                    put(index, &mut sockets[index], socket)
                }
            }
        };
        #[cfg(feature = "alloc")]
        if let Some(index) = &mut self.index {
            index.grow(handle.0);
        }
        self.touch(handle);
        handle
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    /// Keeps an index of what each socket waits for, so that egress and
    /// poll_at do not pass over every socket. See `Index`.
    #[cfg(feature = "alloc")]
    pub fn index(&mut self) {
        let mut index = Index::default();
        for i in 0..self.sockets.len() {
            index.grow(i);
            if self.sockets[i].inner.is_some() {
                index.touch(i);
            }
        }
        self.index = Some(index);
    }

    /// Notes that something may have changed what a socket has to send.
    pub(crate) fn touch(&mut self, handle: SocketHandle) {
        #[cfg(feature = "alloc")]
        if let Some(index) = &mut self.index {
            index.touch(handle.0);
        }
    }

    /// Returns the slots that egress is to visit, or None for every slot.
    /// They are no longer touched, and their times are taken: egress
    /// gives each its new time with `retime`, or touches it again.
    pub(crate) fn egress_slots(&mut self, now: Instant) -> Option<Vec<usize>> {
        #[cfg(feature = "alloc")]
        if let Some(index) = &mut self.index {
            let mut slots = core::mem::take(&mut index.touched);
            for &i in &slots {
                index.is_touched[i] = false;
            }
            while let Some(&(at, i)) = index.times.first() {
                if at > now {
                    break;
                }
                index.times.pop_first();
                index.at[i] = None;
                slots.push(i);
            }
            for &i in &slots {
                if let Some(at) = index.at[i].take() {
                    index.times.remove(&(at, i));
                }
            }
            slots.sort_unstable();
            slots.dedup();
            return Some(slots);
        }
        let _ = now;
        None
    }

    /// Keeps the time that a slot's socket is next due, after egress.
    pub(crate) fn retime(&mut self, i: usize, at: Option<Instant>) {
        #[cfg(feature = "alloc")]
        if let Some(index) = &mut self.index {
            if let Some(old) = index.at[i].take() {
                index.times.remove(&(old, i));
            }
            if let Some(at) = at {
                index.at[i] = Some(at);
                index.times.insert((at, i));
            }
        }
        let _ = (i, at);
    }

    /// With an index, returns the first time that a socket is due: None
    /// if none waits for a time, and Some(None) for now, if a socket is
    /// touched. Without one, returns None.
    pub(crate) fn first_time(&self) -> Option<Option<Instant>> {
        #[cfg(feature = "alloc")]
        if let Some(index) = &self.index {
            if !index.touched.is_empty() {
                return Some(Some(Instant::from_millis(0)));
            }
            return Some(index.times.first().map(|(at, _)| *at));
        }
        None
    }

    /// The number of slots, filled or not.
    pub(crate) fn slots(&self) -> usize {
        self.sockets.len()
    }

    /// Touches a slot, if a socket fills it.
    pub(crate) fn touch_slot(&mut self, i: usize) {
        if self.sockets.get(i).is_some_and(|s| s.inner.is_some()) {
            self.touch(SocketHandle(i));
        }
    }

    /// The slot of a socket, as mutable, if it has one.
    pub(crate) fn slot_mut(&mut self, i: usize) -> Option<&mut Item<'a>> {
        self.sockets.get_mut(i)?.inner.as_mut()
    }

    /// Names the socket that the next TCP segment is expected to be for.
    pub fn hint(&mut self, handle: Option<SocketHandle>) {
        self.hint = handle;
    }

    /// Takes the hint, if it names a socket of type T.
    pub(crate) fn take_hint<T: AnySocket<'a>>(&mut self) -> Option<SocketHandle> {
        let handle = self.hint.take()?;
        let item = self.sockets.get(handle.0)?.inner.as_ref()?;
        T::downcast(&item.socket).map(|_| handle)
    }

    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        self.touch(handle);
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        self.retime(handle.0, None);
        match self.sockets[handle.0].inner.take() {
            Some(item) => item.socket,
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.items_mut().map(|i| (i.meta.handle, &mut i.socket))
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }
}

#[cfg(feature = "alloc")]
impl Index {
    fn grow(&mut self, i: usize) {
        if self.at.len() <= i {
            self.at.resize(i + 1, None);
            self.is_touched.resize(i + 1, false);
        }
    }

    fn touch(&mut self, i: usize) {
        if !self.is_touched[i] {
            self.is_touched[i] = true;
            self.touched.push(i);
        }
    }
}
