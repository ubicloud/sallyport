# sallyport

sallyport puts a WireGuard interface inside a Ruby process. There is no
TUN device, no routing table and no privilege: all that the system sees
of a tunnel is a UDP socket. A TCP connection through the tunnel is a
socket with a descriptor of its own, so `IO.select`, OpenSSL and Net::SSH
use it as they use any other socket.

```ruby
require "sallyport"
require "net/ssh"

tunnel = Sallyport::Tunnel.new(File.read("wg0.conf"))

socket = tunnel.connect("10.9.0.1", 80)
socket.write("GET / HTTP/1.0\r\n\r\n")
puts socket.read

Net::SSH.start("10.9.0.1", "admin", proxy: tunnel) { |ssh| puts ssh.exec!("uptime") }

listener = tunnel.listen(8080)
client = listener.accept
puts client.remote_address.ip_address

tunnel.close
```

A tunnel takes a configuration in the format of wg-quick(8), as above, or
the parts of one:

```ruby
key = Sallyport.private_key
puts Sallyport.public_key(key)

tunnel = Sallyport::Tunnel.new(
  private_key: key,
  addresses: ["10.9.0.2", "fd09::2"],
  peers: [{
    public_key: "the peer's public key",
    endpoint: "198.51.100.7:51820",
    allowed_ips: ["10.9.0.0/24", "fd09::/64"],
    persistent_keepalive: 25
  }]
)
tunnel.peers.each { |peer| puts "#{peer.public_key} #{peer.alive?}" }
```

## How it is made

The gem is a Rust library behind a C ABI of eleven functions, which Ruby
binds by hand with Fiddle. [boringtun](https://github.com/cloudflare/boringtun)
is its WireGuard and [smoltcp](https://github.com/smoltcp-rs/smoltcp) is
its TCP. The repository holds a copy of each in `ext/sallyport/vendor`,
and the library is built with those. `ext/sallyport/vendor/README.md`
says where each copy is from, and `tools/deviations` lists what has been
changed in each, by class. To install the gem is to build the library,
which takes Cargo.

Each tunnel has a thread of its own, which never takes the GVL. The
thread owns the UDP socket, the WireGuard sessions and the TCP stack.

Each connection is a Unix socket pair. Ruby holds one end, and that is the
descriptor that it selects on and gives to OpenSSL. The thread holds the
other end, and moves bytes between it and the TCP socket. Both have
bounded buffers, so each direction has flow control from end to end.

No call into the library waits for the tunnel's thread, but the call
that closes the tunnel. `connect` gets a descriptor at once, and the
outcome arrives on it as its first byte. So Ruby waits in its own I/O,
where a timeout or an interrupt can reach it. A listener is a socket pair
too, of the kind that keeps messages apart. Each connection arrives on it
as a message that carries the connection's descriptor. `peers`,
`connections` and `dump` each get a descriptor as well, and read the
thread's answer from it.

## What it does not do

- It carries TCP, over IPv4 and IPv6, and nothing else. It does not
  answer a ping.
- It is written for Linux.
- A tunnel does not survive fork. Make it in the process that uses it. If
  a child is forked while a tunnel is open, it has copies of the tunnel's
  descriptors. Until the child ends or calls exec, the UDP port stays
  bound, and the sockets of the parent do not reach end of file when the
  tunnel closes.
- An exception from another thread, as `Thread#kill` and `Timeout` raise
  one, cannot leave a tunnel or a descriptor without an owner while a
  call makes it. Ruby checks for one again as the call returns, after
  the call has handed on what it made and before the caller holds it. An
  exception there leaves what was made to the collector. Ruby does not
  hold back the exception of a signal in the same way, so Ctrl-C can
  leave a tunnel or a descriptor without an owner at the moment that a
  tunnel is made or closed, or a connection is begun or accepted.
- `Tunnel#close` waits for its linger, and nothing ends that wait
  sooner. An exception from another thread waits with it. So does a
  signal, if the main thread is the one that closes. Every other call on
  the tunnel waits for the close as well.
- When the linger is over, the close resets each connection that has not
  ended. It resets one sooner whose peer has acknowledged the end of its
  stream and not ended its own. Linux takes a reset only at the number
  that it expects next, and answers another in its window with an ACK
  (RFC 5961, section 3.2). The number is SND.NXT if the peer took all
  that the tunnel sent, SND.UNA if it lost all that it has not
  acknowledged, and one between them if it lost a part. So the close
  resets each connection at SND.NXT, and at SND.UNA too where the peer
  has not acknowledged all that was sent. It sends each reset twice,
  10 ms apart, as one may be lost. The connections begin their resets
  in turn, a millisecond apart, so that the close of many connections
  sends no burst that a buffer on the way has no room for.
- Once the tunnel has stopped, nothing answers the ACK of a peer that
  takes neither reset. So where a connection was reset at SND.UNA, the
  close serves on after the linger for twice the longest smoothed round
  trip of the connections that it reset, for 50 ms at the least and
  500 ms at the most. It then answers each segment for a connection that
  is gone with a reset at the number that the segment acknowledges, and
  the peer takes that one. So a close can take up to 500 ms more than its
  linger, and a linger of 0 too. What a peer sends does not make it
  longer. Where each peer had all that it was sent, the resets have left
  about 20 ms after the linger, and the close ends then.
- `connect` takes an IP address, because a tunnel has no resolver. The
  host name of a peer's endpoint is resolved once, when the tunnel starts.
  If the resolver fails for now, as it can at boot, `Tunnel.new` raises
  `SocketError`, and the same configuration may give a tunnel later. A
  name that has no address raises `ArgumentError`.
- A tunnel does not connect to itself. `connect` raises
  `Errno::ENETUNREACH` at once for an address of the tunnel, and for a
  loopback, multicast, broadcast or unspecified address, since no peer
  can have one. Linux's `tcp_v4_connect` (net/ipv4/tcp_ipv4.c) refuses
  an IPv4 multicast or broadcast address in the same way, but Linux
  connects to a loopback address on the machine itself.
- On a system that has no IPv6, the tunnel's UDP socket is an IPv4 one,
  and a peer at an IPv6 endpoint is not reached. Nothing says so: the
  tunnel starts and lists the endpoint, no handshake comes, and a
  connection to the peer times out.
- A peer that the configuration gives no endpoint for is reached only
  once it has spoken. When a tunnel closes, the process keeps where each
  peer was heard last. The next tunnel of the process that has the same
  keys starts with that endpoint, and greets the peer there with a
  handshake. The peer may still hold the session of the old tunnel,
  which the new one cannot read. Without the greeting, wireguard-go and
  the kernel's WireGuard would begin a handshake only once data that
  they sent had no answer for 15 seconds, or once their session was two
  minutes old, and a keepalive is not data. A tunnel of another process,
  or one started before the old one closed, has no endpoint for the
  peer. It answers what the peer sends in the old session with a
  handshake initiation, to the address that the message came from, once
  in five seconds at the most. It does not take that address for the
  peer's endpoint, since nothing vouches for it. The kernel's WireGuard
  and wireguard-go send a keepalive ten seconds after the last data that
  they read. So after a close that ends connections, such a tunnel is
  reached within 15 seconds. Otherwise it is reached at the peer's next
  keepalive or packet.
- A `Sallyport::Socket` is a `UNIXSocket`. Its `remote_address` is the
  peer's address and port. Its `local_address` is not an address of the
  tunnel, and a TCP option that is set on it has no effect.
- A reset from the peer reads as the end of the stream, where a TCP socket
  of the kernel raises `Errno::ECONNRESET`. It reads as `ECONNRESET` here
  only if the socket still held bytes that the tunnel had not taken. A
  write after a reset raises `Errno::EPIPE` or `Errno::ECONNRESET`.
- A socket that has shut down its reading, with `close_read`, goes on
  writing. What the peer sends to it from then on stays in the tunnel,
  256 KiB of it at the most, and the peer is held after that. If the
  socket is closed while the tunnel holds such bytes, the peer is reset,
  unless both streams have ended by then. Linux resets no peer then
  either.
- It agrees to no selective acknowledgement. The section on what the
  other implementations showed says why.
- It does not delay an ACK, as most TCPs do to send it with data. An ACK
  leaves in the turn of the tunnel's thread that took the segments in,
  and one ACK answers all that the turn took in. So a segment that
  arrives alone has an ACK to itself, where most TCPs send one ACK for
  two segments. Segments that arrive faster than the thread turns share
  an ACK. RFC 9293 says that a TCP should delay an ACK (section
  3.8.6.3).
- A connection that has ended leaves no socket to wait in TIME-WAIT. Its
  last ACK has left by the end of the turn that ends it. If that ACK is
  lost, the peer sends its FIN again, and is answered with a reset where
  a kernel sends the ACK again. Neither side has lost a byte by then.
  RFC 9293 has the side that closes first wait there for four minutes
  (section 3.6.1). The wait is also for a segment of the connection that
  arrives late, which is not to meet a new connection that has the same
  addresses and ports. A new connection from the tunnel takes one of
  16,384 ports at random, so a late segment seldom meets a connection
  that has the same addresses and ports.
- A new connection from the tunnel begins at a sequence number that a
  clock gives, plus a keyed hash of its addresses and ports, as Linux
  numbers its own and as RFC 6528 has it. The clock is CLOCK_REALTIME in
  ticks of 64 ns, and goes round in about 275 seconds. A peer that ended
  a connection first holds it in TIME-WAIT, for a minute on Linux. It
  takes a new SYN with the same addresses and ports only if the SYN is
  numbered beyond what the old connection sent. The number is beyond if
  the old connection sent less than an octet in each 64 ns since it
  began, which is about 15.6 MB/s, and began less than about 137 seconds
  before, half of the clock's round. Whether the number of an older
  connection is beyond depends on where in the round the two began. A
  SYN that is not taken waits a second or more for a peer that ends the
  TIME-WAIT at our reset, and until the TIME-WAIT is over for one that
  does not, such as Linux with tcp_rfc1337 set. A random number, which
  smoltcp gives, is beyond in about half of the cases. A clock that is
  set back numbers connections lower until it has caught up.
- The key of that hash is derived from the tunnel's private key, so a
  tunnel that is made again with the key numbers its connections as
  before. Two lives of a tunnel so number a connection between the same
  addresses and ports with one key, and whoever sees the TCP inside the
  tunnel can tell that both came from one tunnel: the peer, and anyone
  that the peer passes the TCP to unchanged. Linux has one key from boot
  to boot, which tells as much.
- It does not leave a quiet connection alone. When nothing has passed on
  a connection for 75 seconds, the tunnel asks the peer for an ACK. When
  the peer has sent nothing for 300 seconds, the tunnel resets the
  connection. So a connection that has nothing to send does not outlast
  an outage of five minutes, as a connection of the kernel does. RFC
  9293 has keep-alives off unless the program asks for them (section
  3.8.4). They are on here because smoltcp counts the silence of a peer
  whether or not anything waits to be acknowledged, which the section on
  what the other implementations showed sets out.
- It takes two segments that the test of RFC 9293 for the sequence
  number of a segment refuses (section 3.10.7.4). One is an ACK that has
  no data and is numbered from the end of the receive window. The other
  is an ACK that has no data, is numbered one below the window and
  acknowledges something new. Without them, two tunnels that write to
  each other can each wait for the other until the connection times
  out, as the section on what the other implementations showed sets
  out. The RFC says in its appendix A.2 that its test can keep an ACK
  from being processed.
- A listener's backlog is 128 connections at most.
- A tunnel answers a peer from the address that the system chooses for
  the way back. On a machine with several addresses, that may not be the
  address that the peer wrote to, and a NAT or a firewall on the peer's
  side may then drop the answer. The kernel's WireGuard answers from the
  address that it was written to.
- A connection has 512 KiB of buffers from its first packet on, and
  keeps them until it has ended. A socket that Ruby has closed can take
  a while to end: up to 60 seconds if the peer does not end its stream,
  and up to 300 if the peer is gone. The tunnel's thread holds a
  descriptor for it as long. If the process cannot have the memory for
  a buffer, it ends, as a Rust program does when an allocation fails.
- It is made for tens or hundreds of connections in a tunnel, and not
  for thousands. A connection that nothing happens to costs the tunnel's
  thread no system call. But smoltcp looks at every socket for each
  packet that arrives, and for each round of packets that leave. Beside
  1,000 idle connections, a busy one carries a sixth of what it carries
  alone, and a byte takes six times as long to go and to come back.

## Looking inside

`Tunnel#peers` gives each peer's endpoint, the age of its last handshake
and its byte counts. `Tunnel#connections` counts the connections.
`Tunnel#dump` returns a description of the tunnel for a person to read,
with a line for each connection.

A tunnel's packets are encrypted on the wire, so tcpdump shows nothing of
the TCP inside. With `SALLYPORT_DEBUG=trace=200` in the environment, or
`debug: "trace=200"` given to `Tunnel.new`, the tunnel keeps a line for
each of its last 200 TCP packets, and `Tunnel#dump` returns them. It
then also returns the account that smoltcp gives of each connection's
socket.

## Tests

| Command | What it runs | What it takes |
| --- | --- | --- |
| `rake test` | The unit tests of the library, and the Ruby tests, in which two tunnels of one process are each other's peer, and a test of Ruby's part of the model `wake`, against a stand-in for the library. | Cargo |
| `rake slow` | The unit tests that wait for a timer of WireGuard or of TCP to run out. | Cargo |
| `rake fixtures` | Builds Wireproxy, an SSH server and `kernelpeer` into `tmp/bin`. The tests that need them are skipped without them. | Go |
| `rake test TEST=test/test_ring.rb` | The tests against Wireproxy, which is wireguard-go with the netstack of gVisor. | `rake fixtures` |
| `sudo env "PATH=$PATH" ruby -Ilib -Itest test/test_kernel.rb` | The tests against the TCP of the Linux kernel, behind wireguard-go in a network namespace. | `rake fixtures`, root |
| `rake vpp`, then `sudo env "PATH=$PATH" ruby -Ilib -Itest test/test_vpp.rb` | The tests against VPP, which the task fetches as packages for Ubuntu 24.04. | root, ethtool |
| `rake tla` | TLC on the TLA+ models. The task fetches TLC. | Java |
| `rake tla:large` | TLC on the large variants of the models, which takes about a quarter of an hour on thirty cores. | Java |
| `rake conform` | A socket pair of the kernel, in each state of the module `pair` that a test can bring about, and a listener's socket pair, in each state of the module `ctl` that the model `ctls` reaches. Then the code that begins a connection and moves its bytes, in every state that TLC reaches of the model of it, and the code that decides what the loop does to a connection outside a pass. Then the stack with sockets of smoltcp, in each state in which the loop sends what a socket owes, removes a connection or resets it, and in each in which something wakes a connection that sleeps. Then the listener of the stack, in each state of the model `listen` that a test can bring about. Then the threads of a tunnel, in each step of the model `wake` that a test can bring about, and Ruby's part of those steps. Then the sockets of the copy of smoltcp, which may do only what TLC says that the model `ack` allows. Then the numbers that connections from the tunnel begin at, and what Linux, FreeBSD and VPP make of them in TIME-WAIT, in each case of the model `isn`. | Java, Cargo |
| `rake vendored` | The tests that smoltcp and boringtun have of their own, on the copies in `ext/sallyport/vendor`. First `rake deviations` checks that each change of a copy is of a deviation that has a class, and that the copies are laid out as rustfmt lays them out. | Cargo, the whole history |

The tests against another implementation put it in a ring. A test writes
to a connection that it made, and reads the same bytes from a connection
that it accepted. So every byte has crossed the other implementation
twice, once with each side as the TCP client. CI runs all of the above
on each push.

The script `bench/bench.rb` prints rough numbers for a machine. They are
the throughput of a connection, the time that a byte takes to go and
another to come back, and what idle tunnels cost. `bench/delay.rb` prints
the throughput of a path that takes time, which a relay between the
tunnels makes.

## Models

Three parts of the library are easier to get wrong than to test, and
each has a TLA+ model. The model `wake` is of what a tunnel's thread
shares with the threads that call the library: how a call reaches the
thread, how a caller is answered, and how the thread and its handle end.
The model `listen` is of one listener: which SYN gets a socket, how many
connections may wait for Ruby, and what becomes of a SYN that arrives
twice or finds no room, and of a connection that its peer resets. The
model `conn` is of one connection for the whole of its life: how Ruby is
answered when it makes one, and how it is handed one that a peer made,
how bytes move between Ruby's descriptor and the TCP socket, what `poll`
is asked about the descriptor, and how the connection ends.

`conn` stands on three more modules. `stream` is what a connection
promises to Ruby and to the peer, with no word of sockets or
descriptors: no byte is lost unless the connection is cut, a stream ends
once, after its last byte, and a connection is cut only for a cause.
`pair` is what the library takes for granted of the kernel's socket
pair, and `sock` is what it takes for granted of smoltcp's socket. Tests
hold the kernel and smoltcp to those two. TLC checks that `conn` then
keeps the promise, whatever Ruby and the peer do, and with Ruby free to
act between any two system calls that the library makes on the pair.
`listen` stands in the same way on `ctl`, which is what the library
takes for granted of a listener's socket pair. A test holds the kernel
to `ctl` too.

A fourth model, `ack`, is of smoltcp and not of this library. `sock`
takes for granted that a peer which is there acknowledges what it is
sent. `ack` is of two sockets of the copy of smoltcp, at the two ends of
one connection, and of a path between them that may lose segments. It
says which segments a socket sends and which it takes, how it numbers a
segment that has no data, and what its timers do. TLC checks that each
octet which the peer told of a window for is acknowledged in the end,
and the FIN of a stream that the program closes: with a window that its
scale rounds, with window probes that cross, with losses, with data that
comes out of order, and with a segment that brings again what the peer
has, with a FIN or without. It checks too that the connection of each
socket ends where both programs close their streams, and, where no
program aborts it, only from CLOSING, LAST-ACK or TIME-WAIT. A socket
that has a timeout ends its connection once the remote has ended its
own. The model found four of the faults that the next section lists,
which the deviations `ack-number`, `probe-timer` and `probe-fin` mend,
`ack-number` two of them. A variant of it that has a fault is the copy
without one deviation, or without a part of one, and TLC finds the fault
in each. The deviations are those three, `ack-below-window`,
`fast-retransmit`, `fin-retransmit` and `receive-window`.

The lines of `ack` that say what a socket does are in the copy, beside
the functions of smoltcp that they describe. A test of two stacks or of
the copy shows each fault that TLC found. The model begins when the
handshake is over, with one end that made the connection and one that
took it. Each end has all its octets from the start, and the ends can
differ in the size of their buffers and of the unit of their windows.
The program of an end can close its stream, as soon as it likes or when
its octets are acknowledged, and its socket then sends a FIN. The
program can also abort the connection, and its socket then sends a
reset, or as at the close of a tunnel, a reset at SND.NXT and one at
SND.UNA where that is lower, each twice, a gap apart. The first of them
leaves at once or after a gap. A socket can have a keep-alive and a
timeout. The connection of a socket ends when the remote acknowledges
its FIN in LAST-ACK, when its timer of TIME-WAIT expires, when it takes
a reset, or when it sends one. The interface answers a segment for a
connection that has ended with a reset. The timeout of the model expires
only once the remote has gone and nothing from it is on its way. That of
the code also resets a connection that is only quiet, but the model
takes a timeout to be longer than a remote is quiet while its connection
lasts. Its path can lose a segment, and carry a segment past an older
one. An end can also be any TCP in place of a socket. Such an end sends
any segment at any time: it stands for a remote that breaks the rules of
TCP, and for a path that delays, repeats or reorders segments without
limit. Five variants have such an end, and TLC checks of them only what
holds of one socket. The numbers of the model are small: at the most
five octets each way, a buffer of four octets, two lost segments, and
one segment carried past an older one. So a socket of the model holds
two ranges of octets that came out of order at the most. A socket of the
copy holds four, and the model has no segment that would make a fifth.
The section on what the other implementations showed says what the copy
does with one. One variant has sizes that a socket of the library can
have, and one end has the buffer of the library, so that a test can
begin with a handshake.

The kernel is held to `pair` by a test of each step. The model `pairs`
lets Ruby and the stack make each move and call that `pair` has, in any
order, with a pair that holds a byte each way and with one that holds
two. `rake conform` has TLC write each step in each state that it
reaches. For each step, a test makes a socket pair of the kernel, brings
it to the state of the step by the steps that lead there from a new
pair, and then makes the step. What the call says, and the pair
afterwards as poll and the kernel's counts show it, must be what TLC
wrote. Where the model has no write by Ruby, the kernel must refuse a
write by Ruby. Where it has no read by Ruby, a read by Ruby must give no
bytes. A byte of the model is a part of what the kernel's pair holds: a
pair of the model that is full is one of the kernel that is full, and
one that holds a byte of two holds about half as much. Linux closes an
end in one call, and a test cannot stop it between the two steps that
`pair` has of a close. So a close is one step in `pairs`, and the test
shows nothing of the states between those two steps, where a write is
refused and poll does not yet report the hangup. `conn` reaches such
states of its pair. A test checks that it reaches no other that `pairs`
does not, until our end of the pair is closed.

The kernel is held to `ctl` in the same way. The model `ctls` lets Ruby
and the stack make each move and call that `ctl` has, with a pair that
holds one connection for Ruby and with one that holds two. A connection
of the model is one of the kernel, or as many as fill the pair where the
pair of the model is full. What each call says must be what TLC wrote,
and so must `Ctl::ended` and the counts of the pair and of `Ctl`
afterwards. A connection that waits for Ruby must hang up once Ruby
closes the listener, and not before. `ctl` sets no bound to the answers
that wait for credit, so in `ctls` the stack sends no more than four
connections that the pair takes. The test gives our end of its pair the
least buffer that Linux allows, so that the pair holds the answers to
all of them. `ctl` says nothing of credit on a pair that Ruby has
closed, and `ctls` has no such step.

The code is held to `conn` in the same way, state by state. `carry` is
the function that moves the bytes of an open connection and decides how
the connection ends. It makes a pass in four steps, and the model has
the same four. `rake conform` has TLC write what the model says of each
state of an open connection that it reaches: what `poll` is asked there,
and the state after a whole pass, or after the step that the state is
at. A unit test gives `carry`, or that step, a pair and a socket that are
records of the model, in each of those states, and the outcome must be
the one that the model has. The model counts bytes, and the test numbers
them: each byte that the pair or the socket is given must be the next of
its stream. So the test fails if `carry` loses a byte, moves one twice
or puts one out of order. The socket of the test keeps each way in a
ring, as smoltcp's socket does, and gives what it holds, or its room for
more, only as far as the end of the ring's storage. `carry` has to ask
again for the rest. The test makes each step with each pair of places in
the storage where the two rings can begin. In the model Ruby acts
between two steps, so each step is run in the states that Ruby can bring
about before it. A change that makes `carry` do otherwise than the model
says fails that test. The test holds `shake` to the model in the same
way, which is the function that decides what has become of a handshake,
and then `greet` and `admit`, which decide what `step` does with the
handshake: whether the connection opens, what Ruby is told, and whether
the socket is reset. In each state of a handshake and of an open
connection, the test also holds whether `poll` returns for the
connection. That follows from what the code asks of poll and what `pair`
says that poll reports, and it must be what the model has.

The loop of the stack does three things to a connection outside a pass,
and a function decides each of them. When the tunnel closes, `forsake`
leaves the pair as Ruby leaves one that it closes. When the linger is
over, `finish` resets the socket of a connection that has not ended. At
the end of each turn, `swept` says whether the connection goes. `rake
conform` has TLC write, for each state in which the loop may do one of
these, what the model says of it. A unit test gives the function a pair
or a socket that is a record of the model, and the outcome must be the
one that the model has.

A test of real sockets holds the stack itself to the lines of `finish`
and `swept`, and to lines of what `poll` sends at the end of a turn. For
each line, it brings a socket of smoltcp to the state that the line has,
with another stack as its peer, and gives the connection the line's
phase. The stack has two other connections before it: one that is open,
and one that is dead and whose socket owes nothing. The stack then sends
what its sockets owe, and sweeps. A socket that owes more than one reset
sends them 10 ms apart, and the step of the model is then the turns
until it owes one. Or the stack resets what has not ended, as at the end
of the linger, which sends nothing until its next turn, and the first
reset of the connection may wait for its turn among those of the close.
Or it sweeps alone. The packets that the stack sends for the connection,
the socket afterwards, and whether the connection is gone must be what
the model has. The open connection has a reset to send, which the stack
must send, and the sweep must not wait for it. The sweep must remove the
dead connection. Where the two ends may have ended their streams in
either order, the test brings the socket to the state of smoltcp that
each order leaves.

Another test of real sockets holds what gives a connection cause for a
pass. TLC writes, for each state in which a connection sleeps, each step
that would wake it: Ruby writes, reads, shuts or closes its end, a
packet comes, a time comes, the listener closes or Ruby takes a
connection from it, or the tunnel closes. A line has the phase of the
connection. Of an open connection, it also has what poll is asked of
the pair, whether Ruby has left, whether the connection waits for the
peer's FIN alone, and whether Ruby has ended its stream. For each line,
the test brings a connection to rest in that state, and the stack must
have the connection so. Nothing that the stack takes in or that poll
reports may give the connection cause then. The test then has the step
happen. For a time, the stack's clock goes on, and the socket times out
where the peer is silent. The loop finds that a time has come when it
looks at every connection, as it does every quarter of a second, and in
the test it looks only after a time. Once the stack has taken in the
packets and looked at what poll reported, the connection must have
cause for a pass, or be gone where the model removes it.

The listener of the stack is held to `listen` by a test of real sockets.
`rake conform` has TLC write each step that the model has from each
state that it reaches, with the states that the step may lead to. The
test plays two or three peers and Ruby against a stack that listens.
From each state that it brings the stack to, it has each event happen
that the model has there: a SYN to an address of the tunnel or to
another, a reset, the ACK that ends a handshake, a turn of the loop, a
turn once a handshake is old enough to give up, and Ruby taking a
connection or closing the listener. The state of the stack afterwards
must be one that the model allows, and a turn must leave no step of the
loop undone. In the end the stack must have been in each state that TLC
reached. The model may take the steps of a turn in another order than
the stack does. So where some order of them passes through a state on
the way to where a turn of the stack ends, the test takes the state as
reached. In the model a turn may also hand Ruby a connection before step
removes an older one that its peer reset, and Ruby may act between the
two. The stack steps connections in the order they were made, so it
never comes to the few states that follow. In each of them a connection
that its peer reset is still there, and every peer has been given one.
The test does not require the stack to come to such a state. The variant
`small-pair` is left out, as a pair of the kernel holds more connections
than the largest backlog.

The threads of a tunnel are held to `wake` by a test of real threads.
`rake conform` has TLC write each step that the model has from each
state that it reaches, with the thread that takes it. In a build for
tests, a thread that the test holds stops at each place in the code
where a step begins, until the test lets it go. There a caller names the
two ends of the pair that it has made, and the tunnel's thread names the
commands that it has taken and not yet done, so that the test can look
at their descriptors. In the library the place is nothing. The test
plays Ruby's part: the lock of a Tunnel, the holder of its handle, the
threads that call the library, and the one that closes the tunnel. For
each step, it starts a tunnel and brings it to the state of the step by
the steps that lead there from the start. Then it lets the thread of the
step go to its next stop. Where the step is a panic, the thread panics
there instead. After each step the code must be in the state that TLC
wrote: where each thread stands, which commands are queued, whether the
thread is told to stop and takes commands, whether the eventfd counts a
wake and is still open, who holds our end of each caller's pair, and
whether the handle is freed. Our end counts as closed only once the
other end hangs up and no descriptor of the process is open on our end,
since a descriptor that is shut down also makes the other end hang up. A
caller that comes once the thread refuses commands must fail with
ENETDOWN and leave neither end of its pair open, and any other caller
must be given Ruby's end. A caller asks for a listener, which the thread
keeps until it lingers, for a connection to an address that no peer has,
which the thread refuses, or for the number of connections, which the
thread answers at its next turn. The test chooses what each caller asks
for by what the steps do with its command, and it takes each step with
each kind of command that the step moves or closes. Where poll is to
return with no wake, the test sends the tunnel a datagram. Where the
model has the thread that closes the tunnel wait for the tunnel's thread
to end, the test lets it go on. It must not go on, and it must come to
wait as pthread_join waits: in the kernel, for the tunnel's thread to
end, with no limit of time. The model lets the thread do the commands
that it took in any order, and the code does them in the order of the
queue. The model also lets the thread keep a descriptor as it lingers.
The code keeps one for a connection to an address that a peer routes to,
and for an answer longer than its pair holds that Ruby has not read. The
tunnel of the test has no peer, and its answers are short, so in the
test the thread keeps none: it closes its listeners as it lingers, and
it has answered each question at the turn before. So the test leaves out
each step in which the thread does a command before one that was queued
before it, or keeps a descriptor as it lingers, and the steps from the
states that only such a step leads to. That is a few steps in a hundred.
The test takes one step at a time, so it shows nothing of a race inside
a step. A caller that tests `dead` before it takes the lock of the
commands passes it, and so does a thread that sets `dead` after it has
let the lock go. A tunnel that the test closes has no connections, so
the test shows nothing of a thread that lingers to serve them.

Ruby's part of `wake` is held to it by a Ruby test, in which a stand-in
for the library, and the holder of the handle, stop each thread where a
step of the model begins. Two or three threads call the library: one
connects, one listens and one asks how many connections the tunnel has.
Another thread closes the tunnel. The test takes the threads along each
step that the model has for them. After each step, each thread must be
where the model has it, and so must the lock, the handle, and whether
the library freed it. Where the model has a thread wait for the lock,
the thread must wait. A call on a closed tunnel must raise IOError and
not reach the library, and a thread that holds the lock must not take it
again. The closing thread raises in itself once it has taken the handle,
and the exception must wait until the library has freed the handle.
`rake test` runs the test on steps of its own. `rake conform` runs it
with the steps that TLC wrote, and the test first checks that its steps
are those of the model, as Ruby's threads see the model.

The copy of smoltcp is held to `ack` by a test of its own, which `rake
conform` runs too. TLC writes each step that the model allows a socket,
in each state that it reaches of the small configurations that have no
fault. A timer has its step wherever it runs, and so has the second
after a challenge ACK, though the model lets either end only while few
segments are on their way. The timer of TIME-WAIT has its step only
where the socket has nothing to send. The test has two parts. The first
joins two sockets of the copy by a path. Where the ends have sizes that
a socket of the copy can have, the sockets begin with a handshake on
that path, and must then be the new sockets of the model. From each
state that it brings them to, it tries each event that the model has
there: a socket is dispatched, a timer expires, the second after a
challenge ACK ends, a segment arrives or is lost, a program reads, a
program closes its stream or aborts the connection, or a timeout
expires. The test also has a timer expire, that second end and a timeout
expire where the model has a step for it but the path does not let it
come. It does so once for each socket that it tells apart, and does not
go on from there. Where the path may carry a segment past an older one,
each segment on its way may arrive. An end that is any TCP has no socket
in the test. In each state it sends each segment that the model allows
it. The second part makes a socket for each step that TLC wrote, in the
state of that step, and has the event of the step happen to it. Where
the model has a step for the socket afterwards, the test then dispatches
it once more. That shows what the event left in a field that the model
does not name. In both parts the segment that the socket sends, and the
socket afterwards, must be an outcome that TLC wrote for the step. The
streams begin at one of three pairs of numbers. In two of them, the
numbers of one stream pass 2^31, where the signed number that smoltcp
keeps changes its sign, and those of the other pass 2^32, where they go
back to 0. The first part takes a pair for each configuration in turn,
and the second part takes each pair. The test has two rules of its own.
The model has the numbers of the octets and not the octets, so the
octets that a socket sends, takes, holds and gives to a program must be
those of the stream. The model has no clock, so no timer of a socket may
be due after an event. A change that makes a socket do what the model
does not allow in one of those states fails the test.

That test shows less than the test of `conn` does. The model allows a
socket more than the code does, as it leaves free some choices that the
code makes. It has no congestion window, so a socket may send a segment
that is shorter than the window has room for. It says of the duplicate
ACKs that a socket has had only whether they are three, so a socket may
make a fast retransmission at any duplicate ACK. The test has the code
make each such choice: a socket sends with each cap on its congestion
window, and a segment that has no data and is no reset arrives also as
the third duplicate ACK, with a FIN or without. So the second part goes
both ways. Each outcome that the model allows at a step must be one that
a socket made for the step comes to. The first part goes one way. It
searches twice. In one search its sockets have no congestion controller,
so that the caps give them each window that a controller could, and two
sockets come to nearly all of the steps that TLC wrote for them. In the
other its sockets have Cubic, as the sockets of the library do, so that
the test fails where Cubic leaves a window too narrow for a step of the
model. Each search goes on from a state once. It tells states apart
without the clock, the estimate of the round-trip time and, but for the
window of Cubic, the congestion controller, so it can miss a state that
those alone lead to. The second part comes to every step, but in a
socket that the test made. What the model does not say of a socket is
there as in a new socket, such as the congestion window. Only the
buffers of a socket differ. They begin one octet into their storage, so
that what they hold can go around the end of it, and in the second part
the transmit buffer of a socket that sends begins at each place in its
storage. Where no handshake can give the sizes of the model, the test
sets the fields of its sockets to them: the MSS of a remote is 48 octets
at the least, and a small buffer gets no window scale. The timers of a
socket are as long as those of the library: the retransmission timer
waits 200 ms at the least, a keep-alive asks a quiet remote to answer
after 75 seconds, and a timeout ends a connection whose remote has sent
nothing for five minutes. The clock of a socket goes on only when they
expire, and the test fails where the timers of a socket have its clock
go as far as its timeout before it hears from the remote. The model has
no clock, so the test shows nothing of how long a timer runs. So it does
not show that the timer of a probe doubles its wait, or that a socket
sends one challenge ACK in a second. The library sets no delay for an
ACK, and the model has none. A segment goes from one socket to the other
as the record that smoltcp has of it, and not in the form that it has on
the wire. TLC takes for granted that a socket which has cause to send is
dispatched, and that a timer which runs expires. That is the work of
`Stack::poll` and of the thread that calls it, which the test does not
reach. The test that holds the stack to `conn` shows that `poll` sends
the ACK or the reset that a socket owes.

A fifth model, `isn`, is of the number that a connection from the tunnel
begins at. It has one pair of addresses and ports, and connections that
have it one after another, against a peer that holds each in TIME-WAIT
once it has ended it. A connection sends octets, the time goes on, and
the tunnel can be made again with its private key or be given another.
The peer takes a SYN as Linux does, with tcp_rfc1337 set or not, as
FreeBSD does or as VPP does, by the rules of their sources, which the
comments name. TLC checks that a SYN which meets a TIME-WAIT of a
connection with the same private key is taken, and that our reset ends
no TIME-WAIT. That holds unless the old connection used more numbers
than the clock went on by since it began, or began half of the clock's
round or more before. The variants that must fail have a random number,
a key that is drawn at random when the tunnel is made again, and a clock
that steps back. `rake conform` has TLC write each SYN that meets a
TIME-WAIT. A unit test has the code number the two connections, and a
number of the model stands for 2^28 numbers of the code. The differences
of the code's numbers must be those of the model, and so must what each
peer's rule, as its C has it, makes of them. A SYN after a new private
key is held to neither, since the model's keys are not those of the
code.

A sixth model, `wg`, is of the sessions and timers of WireGuard at the
two ends of a path: those of the copy of boringtun, as `peers.rs` drives
it, and, at an end that the configuration names, those of wireguard-go
where its source differs. Its lines are in `peers.rs` and beside the
functions of the copy that they describe. An end of the model can be
closed and made again with its key, which loses its sessions, its
handshake and its timers, while the other end keeps its session. TLC
checks that a program which has a packet for the other end reaches it
within ten ticks once the path is calm. The tunnel is made again in its
first two ticks, and its program sends once in the first ten. Where the
tunnel is given the endpoint of the peer, it reaches the peer. The
variants `unheard` and `unheard-copy` give it none, with wireguard-go
and the copy as the peer, and `silent` has a peer with no persistent
keepalive. The tunnel starts with the endpoint at which the old one
heard the peer, greets the peer, and reaches it in each. In the variants
`unheard-new` and `silent-new` the tunnel is made again in a new
process, which keeps no endpoint. It answers the peer's keepalive in the
old session with an initiation, and reaches the peer in `unheard-new`.
In `silent-new` the peer has no persistent keepalive, and TLC finds that
the tunnel then hears nothing from it, as "What it does not do" says.
Four more variants check rules of the timers, with the copy at both ends
and a path that loses nothing: no handshake comes while each packet is
answered, a keepalive answers data, no session is used once it is
REJECT_AFTER_TIME old, only the end that began a session rekeys it for
its age, and no initiation follows the last sooner than REKEY_TIMEOUT.
In the fourth, `crossed`, the two ends begin with no session and send
at once, so that their initiations cross. Each of five fixes of the
copy's timers is left out of a variant, and TLC finds the fault that it
mends. The fifth fix keeps an initiation from following the last sooner
than REKEY_TIMEOUT. Its variant, `no-limit`, has a configuration of its
own, and the large variant `limit` checks every rule of the timers in
that configuration.

A model is written in the source, as comments beside the code that each
line describes:

```rust
// TLA-wake> \* The wake comes after the lock is let go. The thread may have taken the
// TLA-wake> \* command by then, and may even have ended.
// TLA-wake> CWakeTo(r, c) == When(r.cpc[c] = "wake", Woke([r EXCEPT !.cpc[c] = "return"]))
// TLA-wake> CWake(c) == s' \in CWakeTo(s, c)
```

`tools/tla` gathers the lines of each model into a module and runs TLC on
it. Its first lines say how the comments are written. A model has
variants, and most of them have a fault that the code avoids. TLC must
find the fault in each, which shows that the model can.

The configurations that `rake tla` checks are small, so that a laptop
checks them in a few minutes. `conn`, `ack` and `wg` also have large
variants, in lines that begin `TLA-conn.large/`, `TLA-ack.large/` or
`TLA-wg.large/`. That of `conn` has the sizes of its variant `roomy`,
and checks every property, where `roomy` checks two. That of `wg` is
`no-limit` with the limit kept. Each of those of `ack` has a few of the
things that its small variants have one at a time, and the comment
beside it in `ext/sallyport/src/sock.rs` says which. None of those of
`ack` has a path that carries a segment past an older one, a keep-alive,
an end that is any TCP, ends of different sizes, or the sizes of a
socket of the library.
None has a program that closes its stream while a timer can expire with
a segment on its way, or an abort or a timeout on a path that can lose a
segment.
`rake tla:large` checks them, which takes TLC about a quarter of an
hour on thirty cores, and more than an hour on four. For a configuration
of your own, run `rake tla:extract` and give TLC one beside the modules
in `tmp/tla`. `TLC_OPTS` and `JAVA_OPTS` pass options to TLC and to Java,
and `TLA_JOBS` is how many runs of TLC are made at once.

## What the other implementations showed

The tests against other implementations, and the models, found the
following. Each is something that another project may want to know of,
and most name the test that shows it.

smoltcp, at the commit that `ext/sallyport/vendor/README.md` names. The
copy in this repository mends a fault where a deviation is named, and
`tools/deviations show` prints the deviation:

- Release 0.14.0 panics when a peer fills a receive window whose edge the
  window scale rounded back. The fix is on the main branch and in no
  release, which is why a commit is named.
- A window that has a scale is rounded down to it, so the end of the
  window moves back by a few bytes as the buffer fills. A segment is
  taken as far as the end that the socket has on record, which its last
  ACK gave. smoltcp has done so since release 0.13.0. Before that it
  took a segment as far as its buffer had room, which is as far as any
  end that it gave. RFC 7323 says in section 2.4 that a receiver must
  take, as in window, a segment that was in window for any ACK that it
  sent. If the peer sent as far as an earlier end, the last bytes of
  the segment are dropped and its FIN is taken all the same. RFC 9293
  has what lies outside the window trimmed off a segment before the
  segment is processed, and a FIN with it (section 3.10.7.4). The program
  then reads the end of the stream without those bytes. While the window
  is shut, nothing from that peer counts as heard, and the timeout
  resets a peer that is there. The deviation `receive-window` mends
  this: the socket takes a segment as far as any end that it gave
  (`a_stream_that_ends_where_the_window_ends_is_read_whole`,
  `a_peer_that_has_filled_a_shut_window_is_still_heard`).
- The window of a SYN is not scaled, and the socket shifts it by the
  window scale all the same when it judges a segment. Until its next
  segment has left, a socket whose buffer is more than 64 KiB takes
  more than the buffer holds, and panics. A peer can do that to a
  program with the segments that it sends straight after the handshake.
  The project has a report of this, which is its issue 1227.
  `receive-window` holds a segment to the room in the buffer
  (`test_window_of_syn_ends_with_buffer`, among the tests of the copy).
- A keep-alive carries the window as it is when it is sent, and so does
  a probe of a window that the peer has shut. The socket keeps no record
  that it gave a window in either. If a peer takes the window from such
  a segment, it may send further than the socket takes. Linux takes it
  from a keep-alive that follows data. There too the FIN of a segment
  that was cut is taken. `receive-window` mends this as well: the two
  count as giving a window, and the FIN of a segment that was cut is
  passed over (`a_fin_is_not_taken_with_a_segment_that_the_window_cut`).
- A FIN that comes with data that the socket already has is not taken.
  The socket judges the segment by its data alone, which is all before
  the window, and answers with an ACK. RFC 9293 counts a FIN in the
  length of a segment (section 3.4), so the last sequence number of the
  segment is in the window. A peer sends such a segment when the ACK of
  its last data was lost and it has closed since. Linux can put its FIN
  on data that it sends again. The stream then ends one retransmission
  later. The deviation `fin-after-old-data` mends this
  (`a_fin_that_comes_with_bytes_again_is_taken`).
- A socket drops a segment whose ACK is older than the oldest byte that
  it waits to have acknowledged, and drops the data and the FIN of the
  segment with it. RFC 9293 has only such an ACK ignored, and the rest
  of the segment processed (section 3.10.7.4). When the path reorders
  two segments of the peer, the second can arrive first with a newer
  ACK. The socket then drops the data of the first, and waits for the
  peer to send it again. The deviation `old-ack` mends this: the socket
  ignores the ACK and takes the rest. A challenge ACK still answers an
  ACK that is older by more than the widest window that the peer told
  of, and its segment is dropped, as RFC 5961 says in section 5
  (`test_established_old_ack_with_data`, among the tests of the copy).
- The `Debug` of a TCP socket writes every byte of its two buffers,
  whether or not they hold anything. For two buffers of 256 KiB that is
  1.6 MB of text, which takes 10 ms. The deviation `ring-debug` mends
  this (`test_debug_leaves_out_the_storage`, among the tests of the
  copy).
- After a retransmission timeout, a socket numbers an ACK that has no
  data from where it sends its data again, and not from the highest
  sequence number that it sent. A peer that has all of that data takes
  no segment that is numbered below it, and so does not use the ACK.
  When two sockets each lose the ACKs of a flight, each then sends the
  same segment to the other until they time out. The project has a
  report of this, which is its issue 1221. A socket also takes no ACK
  that is numbered from the end of its receive window while it lacks a
  byte of that window. A peer that has filled the window numbers its
  ACKs from there. RFC 9293 has an ACK numbered from SND.NXT, which no
  timeout moves back (sections 3.10.7.4 and 3.10.8). It notes in
  appendix A.2 that the rules for sequence numbers can keep an ACK from
  being processed. The deviation `ack-number` mends both
  (`flights_whose_acks_are_lost_both_ways_are_acknowledged`,
  `peers_that_fill_each_window_take_each_other_s_acks`).
- The same holds while a socket waits to probe a window that its peer
  has shut. A peer that scales its window tells of none when it has room
  for less than the scale counts, which is 8 bytes for a buffer of
  256 KiB. With `receive-window` it takes the bytes that it told of
  before. So a socket can have sent a few bytes that its peer took,
  beyond the window that it knows of. If the ACK of them is lost, its
  timer runs out, and it waits to probe the window. If it numbers an ACK
  from the byte of its probe, the ACK is below what the peer waits for.
  Two sockets that are each in that state stop, as above.
  `ack-number` numbers an ACK from the highest sequence number sent
  there too, unless that is beyond the window by as much as the scale
  counts. A peer has then taken its window back, and takes an ACK at no
  number but that of the first byte which it has not acknowledged
  (`bytes_past_a_window_that_its_unit_shut_are_acknowledged`). The model
  `ack` found this.
- A fast retransmission is a whole segment from the first byte that is
  not acknowledged, whatever was sent before and whatever window the
  peer has. When less than a segment was in flight, it sends bytes for
  the first time, and can send them beyond the peer's window. The
  project has a report of this, which is its issue 1234. The socket then
  counts bytes as sent that the peer has no room for. If the peer's
  window shuts, the ACKs of the socket are numbered from after those
  bytes, and the peer takes none of them. The deviation
  `fast-retransmit` mends this: a fast retransmission has the bytes
  that were sent, and no others
  (`a_fast_retransmission_has_no_bytes_that_were_not_sent`).
- A socket probes a window that its peer has shut with one byte of its
  data, and does not count that byte as sent. If the peer takes the
  byte, the socket numbers its next ACK one below what the peer waits
  for. The peer answers such a segment as it answers a keep-alive, and
  uses nothing in it. When two sockets probe each other at once, and
  each takes the byte of the other, neither learns that its byte was
  taken. Each sends its byte again until the connection times out. With
  `receive-window` a socket often takes the byte of a probe while it
  tells of no window, because the window scale has moved the end of its
  window back from an end that it told of before. RFC 9293 names
  simultaneous window probes in appendix A.2. The deviation
  `ack-below-window` mends this: a socket processes such a segment if
  the segment acknowledges something new
  (`window_probes_that_cross_are_acknowledged`).
- The timer of a window probe stays set when the peer acknowledges the
  last byte and keeps its window shut. A peer does so when it takes the
  byte of a probe, and it can have room for a byte while it tells of no
  window. The socket then has nothing to probe with. It sends probes
  that have no byte, which the peer does not answer, and it sends no
  keep-alive while that timer is set. So it hears nothing from a peer
  that is there, and its timeout resets the connection. A probe can also
  carry the FIN with the last byte. In FIN-WAIT-2 a timer of the probe
  that has run out is not set again. The socket then sends an ACK at
  every dispatch, and `Interface::poll` does not return. A peer can stop
  a program that way. The deviation `probe-timer` mends this: the timer
  stops when the socket has nothing left to send
  (`an_end_whose_last_byte_probed_a_shut_window_hears_its_peer`, and
  `test_zero_window_probe_exit_on_fin` among the tests of the copy). The
  tunnel also ends a stream only when its bytes are acknowledged, so its
  FIN is on no probe
  (`a_fin_does_not_ride_on_the_probe_of_a_shut_window`). The model `ack`
  found the case that has no FIN.
- Three duplicate ACKs can come while the FIN is all that is in flight.
  The fast retransmission that they bring then sends nothing, and the
  retransmission timer stops. The FIN is not sent again until the socket
  sends a segment for another cause, such as a keep-alive or an ACK of
  data from the peer. A socket that has no keep-alive and a peer that
  waits for the FIN wait for each other. The deviation `fin-retransmit`
  mends this: the fast retransmission sends the FIN again
  (`test_fast_retransmit_fin_alone`, among the tests of the copy).
- When the program has closed its stream, the socket puts the FIN on a
  probe of a window that the peer has shut, with the last byte. The
  socket counts neither as sent. When two sockets probe each other in
  that way, and each takes the byte and the FIN of the other, each
  numbers its ACKs two below what the other waits for. Neither processes
  such an ACK, so each waits in CLOSING for good. The model `ack` found
  this. The deviation `probe-fin` mends it: a probe has no FIN, and the
  FIN follows alone when the peer has acknowledged the byte of the probe
  (`test_zero_window_probes_of_the_last_octet_cross`, among the tests of
  the copy). The tunnel ends a stream only when its bytes are
  acknowledged, so it sends no such probe.
- A socket sends its FIN whatever the window of its peer. When its bytes
  fill that window, the FIN is at the end of it, and the socket numbers
  its ACKs one beyond that end, from after the FIN. A peer that has not
  taken the FIN takes no ACK that is numbered there. Two sockets can
  each fill the window of the other and close, and lose the segments
  that have their last bytes and their FINs. When its timer runs out,
  each sends its first segment that is not acknowledged again, and no
  more, since its congestion window is then one segment. The other has
  that segment, and answers with such an ACK, so neither learns what the
  other has. The model `ack` found this. The deviation `ack-number`
  mends it too: a socket takes an ACK one beyond the end of its window
  (`test_fins_at_the_edge_of_each_window_after_a_loss`, among the tests
  of the copy). The tunnel ends a stream only when its bytes are
  acknowledged, so its timer sends its FIN again, and the peer takes it.
- A socket's timeout counts the time since the peer's last packet,
  whether or not anything waits to be acknowledged. The documentation of
  `set_timeout` says that a connection does not time out while its
  transmit buffer is empty and no keep-alive is set. A connection that is
  only quiet is reset unless a keep-alive is set as well
  (`a_quiet_connection_stays_open_until_its_peer_is_gone`).
- A socket takes data that arrives after the FIN of its peer, and holds
  it for the program. The project has a report of this, which is its
  issue 1232. RFC 9293 has the text of such a segment ignored (section
  3.10.7.4). The tunnel has given the program the end of the stream by
  then, and gives it no more
  (`data_after_the_end_of_a_stream_is_not_read`).
- When TIME-WAIT is over, the socket is cleared, and with it the bytes
  that the program has not yet read
  (`what_ruby_has_not_read_outlasts_time_wait`). TIME-WAIT lasts ten
  seconds, where RFC 9293 has four minutes (section 3.6.1). A peer that
  did not have the last ACK sends its FIN again, and after those ten
  seconds it is answered with a reset. The model `ack` has TIME-WAIT end
  so.
- In LAST-ACK the socket answers an ACK that acknowledges nothing new
  with a challenge ACK, and does not take the window that the ACK carries.
  So it learns that a window which had shut is open again only from its
  next probe (`a_fin_waits_for_a_peer_that_ended_first_to_take_the_data`).
- A reset in SYN-RECEIVED puts a socket that had listened back in LISTEN.
  A program that makes a socket for each SYN has to remove it then
  (`a_handshake_that_its_peer_resets_leaves_no_socket`).
- `connect` to an IPv6 address, from an interface that has no IPv6
  address, sends from the loopback address
  (`an_address_that_the_tunnel_cannot_connect_from_has_no_route`).
- An interface resets a SYN to a broadcast address, to a multicast group
  that it is in, such as 224.0.0.1 or ff02::1, or to `::1`, when no
  socket takes it. It answers a hop-by-hop option of type 0x80 with an
  ICMPv6 Parameter Problem, whatever the packet's destination. Each
  answer comes from the address that the packet was sent to. RFC 1122
  has a TCP drop a SYN to a broadcast or a multicast address (section
  4.2.3.10), and RFC 4443 has an ICMPv6 error come from an address of
  the host (section 2.2). The tunnel gives the stack only a packet to
  one of its addresses
  (`a_packet_for_an_address_that_the_tunnel_does_not_have_is_dropped`).
- Every SYN offers selective acknowledgement, and no setting turns the
  offer off. The socket reports one block at most, and as a sender it
  makes no use of the blocks that it is sent
  (`a_syn_offers_selective_acknowledgement_only_if_the_stack_is_told_to`).
- A socket holds four ranges of bytes that came out of order, and no
  more. It drops the bytes of a segment that would make a fifth, and
  sends nothing in answer. It answers each other segment that comes out
  of order at once with a duplicate ACK. RFC 5681 asks a receiver to do
  so for every such segment, and smoltcp cites it beside that answer.
  The peer has to send the dropped bytes again, and has one duplicate
  ACK fewer to count while it recovers. A socket always takes the
  segment that it waits for, so the stream goes on. Five segments lost
  from one flight are enough, with one that arrives after each
  (`a_segment_that_would_make_a_fifth_range_is_dropped_unanswered`).
- A socket has no congestion control unless one is chosen, and its
  retransmission timer is never less than a second unless that is set
  (`a_socket_has_the_settings_that_the_stack_gives`).

The netstack of gVisor, in Wireproxy 1.1.3:

- When a transfer from netstack loses a whole flight of segments, it
  resumes with two segments at each timeout, and the timeouts double. It
  does this only on a connection that agreed to selective acknowledgement.
  With an outage of 30 ms, a transfer of 6 MiB took more than 25 seconds.
  It took 0.3 seconds once the offer was taken out of the SYNs
  (`test_a_transfer_from_wireproxy_gets_past_an_outage`).

Wireproxy 1.1.3:

- It does not pass on the end of one direction of a connection. When
  either direction ends, it closes both
  (`test_wireproxy_ends_both_directions_when_one_ends`).

VPP 26.10:

- With checksum offload, which is the default, a TCP segment that leaves
  through VPP's WireGuard fails authentication at the peer. The setting
  `tcp { no-csum-offload }` mends that for every segment but a reset
  (`test_a_reset_from_vpp_does_not_arrive`).
- Its test proxy does not pass on the end of one direction either
  (`test_vpp_ends_both_directions_when_one_ends`).

Ruby 3.3:

- `Thread.handle_interrupt` does not hold back the exception that a
  signal raises in the main thread, such as `Interrupt`.
- A thread can be left to wait for a Mutex that is free. Mutex wakes one
  thread that waits when it is unlocked. If that thread is killed before
  it runs, no other is woken, and a thread that waits with its interrupts
  held off then keeps a process from its exit. So `Tunnel#connect` and
  `Tunnel#listen` hold off interrupts only once they have the lock.

boringtun 0.7.1. Here too the copy mends a fault where a deviation is
named:

- It gives a handshake up after 90 seconds, and begins another only when
  it is given a packet to send. Its timers report the expiry before they
  come to the persistent keepalive, so a peer with a keepalive is not
  tried again (`a_peer_with_a_keepalive_is_tried_for_as_long_as_it_is_silent`).
- A program can check the MACs of a handshake first, so that it spends
  no key exchange on a message that fails them. boringtun then checks them
  again, because its function for a message that is already checked is
  not public.
- Its limiter asks for a cookie when handshake messages come fast, and
  bounds nothing more. A sender that has a cookie is taken at any rate,
  and each message costs a key exchange. The tunnel holds each source
  address to a rate while it is under load, as the kernel's WireGuard
  does (`a_source_with_a_cookie_is_held_to_a_rate_under_load`).
- It does not pad a packet, and its source says that this is still to
  do. WireGuard pads each packet with zeros to a multiple of 16 bytes,
  so that the length of a datagram says less of what it carries. The
  tunnel pads the packet before boringtun has it
  (`a_packet_is_padded_to_sixteen_bytes_and_arrives_as_it_was`).
- It keeps the session of each initiation that it answers in one of
  eight places, and sends in the session that is in the place of the
  current one, whether or not the peer has confirmed it. WireGuard sends
  in a session only when the peer has shown that it holds the keys.
  After eight initiations that their sender does not complete, as with a
  preshared key that does not match, the peer reads as alive, and
  packets for it leave in a session that it does not have. The
  deviation `confirmed-session` mends this
  (`a_peer_that_completes_no_handshake_has_no_session`). A session that
  the peer has not confirmed can still push the confirmed one out of the
  eight places. The tunnel then begins a handshake for the next packet.
- A session lasts 180 seconds, and boringtun begins the next one when it
  has something to send and none to send it in. A peer that sends only
  keepalives, every 25 seconds, is without a session for some 20 seconds
  in every 200, and `Peer#alive?` is false then. The first packet brings
  a handshake, which takes a few milliseconds. The kernel's WireGuard
  begins the next session while the old one still holds.
- It does not look at what a key exchange gives. A few public keys give
  zeros with every private key, and a session with such a peer would have
  keys that anyone can make. The tunnel refuses a configuration that has
  one as a peer's key
  (`a_peer_may_not_have_a_key_that_makes_no_secret`). A handshake message
  can carry such a key as its ephemeral key, and the keys of the session
  could then be worked out later from the static key of its sender. The
  deviation `contributory-dh` stops the handshake there
  (`handshake_initiation_rejects_non_contributory_peer_ephemeral_key`,
  `handshake_response_rejects_non_contributory_peer_ephemeral_key`).
  `Tunnel#dump` counts such an initiation among the datagrams from no
  peer, since the handshake stops before it reads the static key that
  names the sender. It counts such a response among those refused.
- It takes and sends a data message with any counter. WireGuard has a
  session refuse a counter of REJECT_AFTER_MESSAGES, `2^64 - 2^13 - 1`,
  or more, and send no such counter, so that no nonce comes twice under
  one key. Only a peer that holds the keys can send such a counter. Near
  u64::MAX the window against replays counts past it, and the counter of
  a session that sends wraps to 0. The deviation `reject-after-messages`
  mends this, and a tunnel whose session has sent that many messages
  begins a handshake for the next packet
  (`counter_from_reject_after_messages_is_refused`,
  `spent_session_results_in_handshake`).
- Once it answers a handshake initiation of the peer that crosses its
  own, it stops retrying its own, though the peer has not confirmed the
  session that it answered. A packet that waits for that handshake then
  waits until the peer sends or the tunnel sends again. Once it has
  answered two such initiations, it refuses the response to its own. The
  deviation `crossed-initiations` mends both
  (`initiation_is_retried_after_answering_the_peer`,
  `response_is_taken_after_the_peer_sent_two_initiations`). The copy
  then retries its initiation until a response comes or the peer
  confirms the session that the peer began
  (`initiation_stops_once_the_peer_confirms_its_own_session`). The
  kernel's WireGuard ends its handshake at that confirmation too, in
  `wg_packet_consume_data_done` (receive.c), and so does wireguard-go,
  in `RoutineSequentialReceiver` (device/receive.go).
- Nothing spaced a new initiation from the last, only the retries of
  one. Once the peer had confirmed a session that it began, which stops
  the tunnel's initiation, and that session left, pushed out of the
  eight places or too old, the next packet began an initiation at once.
  The kernel's `wg_packet_send_handshake_initiation` (send.c) and
  wireguard-go's `SendHandshakeInitiation` (device/send.go) send at most
  one initiation per REKEY_TIMEOUT. The deviation `initiation-limit`
  keeps that limit
  (`initiation_waits_for_rekey_timeout_after_a_stopped_one`).
- Its timers stamp each event with the time of the last call of
  `update_timers`, which sallyport makes every 250 ms. They owed a
  keepalive only for a data message whose stamp was later than that of
  their last send. So a message that came after a send, and before the
  next call, had no answer, and its sender began a handshake 15 seconds
  later. They also sent the keepalive 10 seconds after their last send,
  however soon after the data. The kernel's `wg_timers_data_received`
  (timers.c) and wireguard-go's `timersDataReceived` (device/timers.go)
  count those seconds from the data. The deviation `passive-keepalive`
  mends both
  (`data_after_the_last_send_in_one_tick_is_answered_with_a_keepalive`,
  `a_keepalive_comes_keepalive_timeout_after_the_data`).
- It begins a handshake when data that it sent has had no answer for 15
  seconds. It counted those seconds from the last packet that it
  received, so after a quiet spell of 15 seconds the first packet that it
  sent brought a handshake at once. The deviation `unanswered-send`
  counts them from the first data message that has no answer
  (`a_packet_after_a_quiet_spell_has_time_to_be_answered`).
- It dropped a session only in `update_timers`, and only once the
  session was older than 180 seconds, so the session sent and received
  until the next call after that. The kernel's WireGuard uses no key
  pair of that age, in `wg_packet_send_staged_packets` (send.c) and
  `decrypt_packet` (receive.c). The deviation `reject-after-time` drops
  a session of that age before each data message that is sent or
  received too
  (`a_session_is_not_used_once_it_is_reject_after_time_old`).
- It rekeys a session for its age by the role that it had in the last
  handshake that it completed or answered, and not by its role in that
  session. After crossed initiations, data from the peer can make the
  session that the tunnel answered current, and the tunnel then rekeys a
  session that the peer began. Once it has answered an initiation of
  the peer, it does not rekey a session that it began. The kernel's
  WireGuard reads the role of the key pair that is current, in
  `keep_key_fresh` (send.c and receive.c), and so does wireguard-go, in
  `keepKeyFreshSending` (device/send.go) and `keepKeyFreshReceiving`
  (device/receive.go). The deviation `session-role` keeps the role of
  each session (`responder_of_the_current_session_does_not_rekey`,
  `initiator_of_the_current_session_rekeys_after_answering_the_peer`).
- It stamps a handshake initiation 27 seconds ahead of the kernel's
  WireGuard and of wireguard-go. It adds `2^62 + 37` to the Unix time,
  and they add `2^62 + 10`, in `tai64n_now` (noise.c) and in `stamp`
  (tai64n/tai64n.go). A responder that took a stamp of boringtun
  refuses the initiations of the kernel or of wireguard-go with the same
  key as replays until their stamps catch up. The deviation
  `tai64n-epoch` mends this (`timestamp_is_that_of_wireguard`). That has
  a cost: a peer that saw the old timestamps refuses our initiations as
  replays for up to 27 s after the library is updated, once.

## License

The library is under the Apache License 2.0, which is in `LICENSE`. The
two directories in `ext/sallyport/vendor` are not: each is a copy of
another project, and is under that project's license, which the
directory holds. smoltcp is under 0BSD, and boringtun under the BSD
3-Clause license. When this repository changes something in such a
directory, the change is under the license of the directory.
