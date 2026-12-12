# The libraries in this directory

The library is built with two others, and this directory holds a copy of
each. A copy can be changed here, and a change can be tried against the
tests of this repository and against the tests of the copy. The lines of
a TLA+ model can stand in a copy's source, beside the code that they are
about: `tools/tla` reads them there as it reads them in `src`.

| Directory | Project | Commit | Tree | License |
| --- | --- | --- | --- | --- |
| `smoltcp` | [smoltcp](https://github.com/smoltcp-rs/smoltcp) | `c68ace42306fa6a31b7d3c893043829587a9c7a8` | `ab3e77b748e73c59b035d8734ce13d4d43b29600` | 0BSD, in `smoltcp/LICENSE-0BSD.txt` |
| `boringtun` | [boringtun](https://github.com/cloudflare/boringtun) | `253f7afb2b3df9e952065d10bf2af19913cb176b` | `d16ca4e148aabdc77395f73b0bec5ff5412ee009` | BSD 3-Clause, in `boringtun/LICENSE.md` |

A copy is the tree of its project at the commit that the table gives,
with the deviations that are set out below. Tree is the hash that git
has for that tree. The commit of boringtun is the one that its tag
`boringtun-0.7.1` names. The release 0.7.1 on crates.io names commit
`051c9d47dc9c5cb36e461b7d36dcd673820dc98b` as its source, which is on no
branch of the project and has the same tree.
smoltcp is at a commit and not at a release. Release 0.14.0 panics when
a peer fills a receive window whose edge the window scale rounded back,
and the fix is in no release yet. The crate of boringtun is the
directory `boringtun/boringtun`. The rest of that copy is there because
the license is in the root of boringtun's repository, and not in the
crate.

## Licenses

Each directory is under the license of the project that it is a copy of,
and holds that license. That is so for all that the directory holds:
what this repository changes or adds there is under the same license, so
that a change can be offered to its project as it is. The rest of the
repository is under the Apache License 2.0, in `LICENSE` at its root.

## Deviations

A change that this repository makes to a copy is a deviation. A
deviation has a name, and it has a class, which says what is to become
of it. This is the table of deviations, which lists them all, and the
table of classes follows it.

| Copy | Deviation | Class | What it changes |
| --- | --- | --- | --- |
| `smoltcp` | `receive-window` | `fix` | A socket takes a segment as far as any edge of the receive window that it advertised, which RFC 7323 asks for in section 2.4. It passes over the FIN of a segment that it cut there, since RFC 9293 has what lies outside the window trimmed off a segment, a FIN included (section 3.10.7.4). It takes no octet that its buffer has no room for, which the window of a SYN could ask of it. |
| `smoltcp` | `ring-debug` | `fix` | The `Debug` of a ring buffer leaves out the elements of its storage. That of a TCP socket wrote every octet of its two buffers. |
| `smoltcp` | `ack-number` | `fix` | An ACK or an RST that has no data is numbered from the highest sequence number sent. A retransmission timeout no longer moves that number back to where the data is sent again from. While the socket probes a window that the remote has shut, the number is that of the first octet that is not acknowledged, if the highest sequence number sent is beyond it by a unit of the remote's window scale or more. The remote has then taken its window back from octets that were sent. A window scale alone hides less than a unit, and the remote has taken the octets that it hid. A socket also takes an ACK that has no data at the right edge of its receive window, or one beyond it, which is the number after a FIN at the edge. RFC 9293 numbers such a segment from SND.NXT (section 3.10.7.4), and notes that the rules for a sequence number can keep an ACK from being processed (appendix A.2). |
| `smoltcp` | `fast-retransmit` | `fix` | A fast retransmission has octets that were sent before, and no others. It took a whole segment from the first octet that is not acknowledged, and so sent octets for the first time, also beyond the window of the remote. |
| `smoltcp` | `ack-below-window` | `fix` | A socket processes an ACK that has no data and is numbered one below its receive window, if the ACK acknowledges something new. It answers such an ACK as before. A socket does not count the octet of a window probe as sent. So two sockets that probe each other's window at once, and take each other's octet, number their ACKs in that way. RFC 9293 names simultaneous window probes among the cases of its appendix A.2. |
| `smoltcp` | `fin-after-old-data` | `fix` | A socket takes the FIN of a segment whose data it already has in full. It judged such a segment by its data alone, and took nothing of it. RFC 9293 counts a FIN in the length of a segment (section 3.4), so the FIN is in the window. |
| `smoltcp` | `probe-timer` | `fix` | The timer of a window probe stops when the remote has acknowledged every octet, also while its window stays shut. It ran on with nothing to probe for. The socket then sent probes that had no octet, which a remote does not answer, and no keep-alive, so its timeout reset a remote that was there. In FIN-WAIT-2 it sent an ACK at every dispatch. |
| `smoltcp` | `old-ack` | `fix` | A socket ignores an ACK that is older than SND.UNA, and processes the rest of its segment: the data and the FIN. RFC 9293 has such an ACK ignored (section 3.10.7.4). It took nothing of the segment, and sent nothing back. An ACK older than SND.UNA by more than the widest window that the remote told of, MAX.SND.WND, gets a challenge ACK, and the segment is dropped, as RFC 5961 says (section 5). |
| `smoltcp` | `fin-retransmit` | `fix` | A fast retransmission sends the FIN again when it is alone in flight. It sent nothing then, and the retransmission timer stopped, so the FIN waited for a segment that the socket sent for another cause, such as a keep-alive. |
| `smoltcp` | `probe-fin` | `fix` | A window probe has no FIN. The FIN follows alone, when the remote has acknowledged the octet of the probe. A socket does not count a probe as sent. So two sockets that probed each other's window with the last octet and the FIN, and took both, numbered their ACKs two below the window of the other, and each waited in CLOSING for good. |
| `smoltcp` | `sends-now` | `addition` | `Socket::sends_now` says whether a socket has a segment to send at once. |
| `smoltcp` | `abort-resets` | `addition` | `Socket::abort_with_resets` aborts the connection as `abort` does, and sends a reset at SND.NXT and one at SND.UNA where that is lower, each up to four times. A remote that lost the last segments sent expects SND.UNA, and RFC 5961 has a TCP take a reset only at the number that it expects next (section 3.2). The resets take turns between the two numbers. The first leaves at a time that the caller gives, or later, and each other one a gap that the caller gives after the one before it, so that a loss which takes segments in a burst takes fewer of them. `Socket::resets_left` says how many are left to send. |
| `smoltcp` | `smoothed-rtt` | `addition` | `Socket::smoothed_rtt` returns the smoothed round-trip time of RFC 6298, if the socket has measured one. |
| `smoltcp` | `isn-generator` | `addition` | `Socket::set_isn_generator` gives a socket a function that `connect` takes the initial sequence number from, in place of a random one. RFC 6528 has a TCP take the number from a clock and a keyed hash of the endpoints, so that a new connection to an endpoint that holds an old one in TIME-WAIT begins beyond the old one's numbers. smoltcp has neither a clock of real time nor a secret. |
| `smoltcp` | `model-steps` | `local` | A test holds sockets to the steps of a file that TLC writes from a TLA+ model. It joins two sockets by a path and tries each event from each state that they come to, and each timer and timeout that the path holds back there, and it makes a socket for each step of the file. Where the sizes allow, the two sockets begin with a handshake. Their streams also begin at numbers that pass 2^31 and 2^32 after the first octet. An end that the model has as any TCP sends each segment that the file allows it. Whatever a socket does must be a step of the file, and its octets must be those of the stream. Where the model leaves the code a choice, such as how long a segment is, the test has the code make each, and each outcome of a step must be one that a socket made for the step comes to. For that the deviation gives a socket in a build for tests a cap on its congestion window, `cwnd_cap`. The two sockets that a path joins are searched with no congestion controller, so that the caps alone give their window, and again with Cubic. The test is ignored unless it is asked for, with the variable `TCP_MODEL_STEPS` set to that file. It reads fields that `ack-number`, `receive-window` and `old-ack` add. Where the file has them, it reads the state of a socket, the FIN of a segment, a reset and a socket whose connection has ended. It has a program close its stream or abort the connection, has the path carry a segment past an older one, and gives a socket a keep-alive and a timeout. A program can also abort the connection with `abort_with_resets`, which `abort-resets` adds, and the test then reads the resets that a socket has yet to send. It has the first reset leave at once, and again after a gap. Those times, the gap between two resets and the least retransmission timeout are as long as the library sets them. |
| `smoltcp` | `lock` | `build` | `Cargo.lock` names the crates that the tests of smoltcp are built with here. |
| `boringtun` | `confirmed-session` | `fix` | A tunnel sends in the session that the peer has shown it holds the keys of, and counts the time since a handshake from that one. It took whatever session was in that place of its ring. |
| `boringtun` | `contributory-dh` | `fix` | A handshake stops at a key exchange with the peer's ephemeral key that gives zeros, as one with a point of small order does. It went on with the zeros, and the keys of the session could then be worked out from the static key of that peer. |
| `boringtun` | `reject-after-messages` | `fix` | A session refuses a data message whose counter is REJECT_AFTER_MESSAGES, 2^64 - 2^13 - 1, or more, before its window against replays sees the counter. It sends no such counter, and a tunnel begins a handshake instead. It took and sent any counter: one of 2^64 - 1 had the window count past u64::MAX, and the counter of a session that sent wrapped to 0. The deviation calls `current_session`, which `confirmed-session` adds, so it rests on that one. |
| `boringtun` | `crossed-initiations` | `fix` | A tunnel that answers a handshake initiation of the peer keeps what its own handshake holds. It goes on retrying its own initiation until a response comes or the peer confirms a session that the peer began, and takes the response to it, however many of the peer's it answers. It stopped retrying once it had answered one, and refused the response once it had answered two. Once the confirmation has stopped the initiation, nothing spaces the next one from it, so if the confirmed session leaves, the next packet begins one at once. Its tests call `handshake_without_confirmation`, which `confirmed-session` adds, so the deviation rests on that one. |
| `boringtun` | `tai64n-epoch` | `fix` | The TAI64N stamp of a handshake initiation is the label `2^62 + 10 + t` for the Unix time t, as that of the kernel's WireGuard (tai64n_now in noise.c) and of wireguard-go (stamp in tai64n/tai64n.go) is. It added `2^62 + 37`, which ran 27 s ahead of theirs. |
| `boringtun` | `passive-keepalive` | `fix` | A tunnel owes a keepalive for a data message that comes after its last send, whatever the stamps of the two, and sends it KEEPALIVE_TIMEOUT after the first such message, as the kernel's wg_timers_data_received (timers.c) and wireguard-go's timersDataReceived (device/timers.go) count it. It owed one only for a message whose stamp was later than that of the send, and sent it once the send was KEEPALIVE_TIMEOUT old, however soon after the data. Each stamp is the time of the last call of update_timers, so a message that came before the next call was owed none. |
| `boringtun` | `unanswered-send` | `fix` | A tunnel begins a handshake when the first data message that it sent after its last receipt has had no answer for KEEPALIVE_TIMEOUT + REKEY_TIMEOUT. It counted that time from its last receipt, and so began a handshake at the next call of update_timers for data that it sent after a quiet spell of that length. |
| `boringtun` | `reject-after-time` | `fix` | A tunnel drops a session that is REJECT_AFTER_TIME old before it sends or receives a data message, as well as in update_timers. It dropped one only in update_timers, and only once the session was older than that, so a session sent and received until the next call after that age. |
| `boringtun` | `session-role` | `fix` | A tunnel rekeys a session for its age only if it began that session, as the kernel's keep_key_fresh (send.c and receive.c) and wireguard-go's keepKeyFreshSending and keepKeyFreshReceiving decide it for the key pair that is current. It decided by the last handshake that it completed or answered, so it rekeyed a session that the peer began, and did not rekey one that it began once it had answered an initiation of the peer. Its tests call `tick_for`, `sent` and `is_initiation`, which `crossed-initiations` adds, so the deviation rests on that one. |
| `boringtun` | `initiation-limit` | `fix` | A tunnel sends no handshake initiation within REKEY_TIMEOUT of its last, as the kernel's wg_packet_send_handshake_initiation (send.c) holds it to, and format_handshake_initiation gives Done until then. Setting the private key forgets when the last was sent, as wg_noise_expire_current_peer_keypairs (noise.c) does. It spaced only the retries of one initiation, so once the peer had confirmed a session that it began, which stops the tunnel's initiation, and that session had left the ring, the next packet began an initiation at once. The test rests on `crossed-initiations`, which stops the initiation, and calls `current_session` and `handshake_without_confirmation`, which `confirmed-session` adds. |

| Class | What a deviation of the class is |
| --- | --- |
| `backport` | A commit that the project has, later than the commit of the copy. It goes when the copy moves to a commit that has it. |
| `fix` | It mends a fault of the project, and the project can be offered it. |
| `addition` | It adds what the project does not have, and the project can be offered it. |
| `local` | It serves this library alone, and the project would not want it. It makes the copy fit the library, or it is a test that holds the copy to a model of the library. |
| `build` | It changes what the copy is built with or tested with, and not the source. |
| `model` | The lines of the TLA+ models. A line has this class by its form, which is `// TLA-NAME>` and what follows. The table above does not list them. |

A commit that changes a copy keeps these rules:

- The commit is part of one deviation, and a trailer of its message
  names it, as in `Deviation: receive-window`. A later commit that adds
  to the deviation has the same trailer.
- The commit changes nothing outside the copy but the row of its
  deviation in the table of deviations. The first commit of a deviation
  adds the row, and a later one may change it. The subject begins with
  the name of the copy and a colon, and the message is written for the
  project. So the project can be offered the commit as it is. What this
  library then does with the change is another commit.
- The lines of a model are apart from that. Any commit can put them
  into a copy or change them there, and needs no trailer for them. A
  model changes with the code of this library that it describes, in one
  commit, and that commit can then change the lines in a copy too.
- The commits of the deviations can be made again on the tree of the
  project, class by class in the order that the table of classes has,
  and that makes the copy as it is. So a deviation that the project
  could take never rests on one that it would not take. The class of a
  deviation can be changed in its row for as long as this holds.
- A deviation that is taken out of a copy again keeps its row, which
  then says so, until the copy moves to a newer commit of its project.

`tools/deviations check` holds the history and the table to the rules,
and CI runs it. CI also has rustfmt check each copy with its default
settings, as the checks of each project do, so that a deviation is laid
out as its project wants. `rake deviations` runs both. Two commits
changed the copy of smoltcp before there were rules, and each also
changed files of this library. The tool knows the two by their
subjects.

The tool compares text, and builds nothing. So a `fix` that calls what
an `addition` adds passes it, though the project could not build the
`fix` alone. It also reads no merge. If a merge changes a copy in a way
that neither of its sides has, the commits no longer make the copy as
it is, and the tool names the merge.

```bash
tools/deviations
tools/deviations fix addition
tools/deviations show sends-now
tools/deviations patches tmp/deviations
```

With no argument, the tool lists the deviations of each copy by class.
Each has its line of the table, the lines that it adds and removes, and
its files. With classes, it lists those alone. `show` prints one
deviation as a patch. `patches` writes a file for each deviation, in the
order in which the tool makes them again. The paths in a patch are
those of the project, and the lines of the models are not in it, so
`git am` takes the file in a clone of the project. The lines of the
models are a file of their own, which is the last.

Within a class, the tool makes each deviation whole, in the order of
their first commits, if the commits can be made in that order. Two
deviations of a class can also change the same lines in turn. The tool
then makes the commits of the class in the order of the history. Such a
deviation is in more than one part, and has a patch for each part.

The tool takes the commit that a copy came in with to be the newest
commit at which the directory has the tree of the table of copies. That
commit changed nothing of the copy: the hash is the one that
`git rev-parse COMMIT^{tree}` prints in a clone of the project. All
that came after is in the list.

## Tests

`rake vendored` runs the tests that each project has of its own. For
smoltcp those are the library tests, with its default features and its
two features for congestion control. This library is built with one of
the two, and the default features have neither, so the tests that need
one would not run. For boringtun they are the tests with its default
features, which leave out those that need a TUN device. It runs the
tests of boringtun once more with the feature `mock-instant`, which has
them move a clock of their own. The tests are built without
`--release`, as each project builds its own, so that debug assertions
and the checks for overflow are on. CI runs them on each push. A
deviation brings its tests in the manner of the project, and they run
there.

`rake conform` runs one more test of the copy of smoltcp, which the
deviation `model-steps` adds. It holds sockets to the model `ack`, whose
lines for a socket are in the copy. The test reads a file that TLC
writes from the model, and the task stops unless the test prints that it
held the sockets to that file. It is ignored unless it is asked for,
with the variable `TCP_MODEL_STEPS` set to that file. It is built with
the features that this library asks of smoltcp and with no other, so
that it is of the code of smoltcp that the library runs. The task reads
those features from `ext/sallyport/Cargo.toml`. With the default feature
`log`, a socket would also print what it does at each event of the test.

The test and the model change in different commits. A commit of
`model-steps` changes nothing outside the copy, and `ack` has lines
outside it. So the test gives a socket and a segment with the fields
that those of the file have, and with no other. A field then comes into
the model in two commits that each pass `rake conform`. In the first,
the test learns to give the field, and to read it where a socket of the
file has it. In the second, the model gets the field. A commit of a
`fix` cannot change the test, since the tool makes the fixes again
before the test is there. Such a commit changes the code and the lines
of the model beside it, and keeps the names of the fields that the test
reads.

The file `smoltcp/Cargo.lock` is not from smoltcp, which keeps no lock
file. It names the crates that the tests of smoltcp are built with
here, so that they are the same each time. It is the deviation `lock`.

## A newer commit of a project

Write the deviations as patches. On a branch of its own, put the new
tree of the project in the place of the copy in one commit, and make the
deviations again on top of it. Then merge the branch:

```bash
copy=ext/sallyport/vendor/smoltcp
tools/deviations patches tmp/deviations
git switch -c smoltcp-move
git rm -r -q $copy
git -C /a/clone/of/the/project archive NEW | (mkdir -p $copy && tar -x -C $copy)
git add -f $copy
git write-tree --prefix=$copy/
git commit
git am --directory=$copy tmp/deviations/smoltcp/*.patch
git switch -
git merge --no-ff smoltcp-move
```

`git write-tree` prints the hash of the new tree, which is to be the
hash that `git rev-parse NEW^{tree}` prints in the clone. The commit
that brings the tree in also gives the table of copies the new commit
and the new hash. Leave out the file of a deviation that the project now
has, and take its row out of the table of deviations. Each of the other
files becomes one commit, which has the trailer of its deviation.

The library does not build at the first commits of the branch, because
the copy lacks deviations there that the library uses. The merge keeps
those commits out of the line of commits that each pass the tests:
`git log --first-parent` and `git bisect --first-parent` pass over
them. `tools/deviations` reads them all the same. It finds the new tree
in the branch, and each deviation after it.
