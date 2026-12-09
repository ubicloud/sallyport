# SSH through a tunnel: Net::SSH, and an SSH client in Rust

This is an experiment. It asks whether an SSH client in Rust, bound to
Ruby, is faster than Net::SSH through a sallyport tunnel, and where the
time goes.

## What was measured

- `bench/ssh.rb` runs one client against OpenSSH's sshd 10.6p2, from
  conda-forge through `mise use conda:openssh`.
- On the path `tunnel`, sshd is behind wireguard-go and the kernel's TCP,
  in a network namespace (`bench/support/sshpeer`). On the path
  `loopback`, sshd is on 127.0.0.1, without a tunnel.
- The client `netssh` is Net::SSH 8.3.0, with the x25519, ed25519 and
  bcrypt_pbkdf gems.
- The client `native` is russh 0.66 (with aws-lc-rs) on a tokio runtime
  of two threads, then in `ext/sallyport-ssh` (now in `ext/sallyport/src/ssh.rs`). Ruby binds it with Fiddle in
  `lib/sallyport/ssh.rb`. It takes a copy of the descriptor that
  `Tunnel#connect` gives. Each command is a socket pair to Ruby, as a
  connection of sallyport is. It does not check the host key yet.
- The machine has 4 vCPUs (Xeon, 2.3 GHz). Both ends of the tunnel,
  sshd and the client share them. Ruby 4.0.10 with YJIT, from conda-forge
  through mise. The numbers move by about 15% from run to run.

## Results

Ruby 4.0.10, YJIT, 256 MiB for each transfer. "CPU" is of the client's
process: Ruby, the tunnel's thread, and the threads of russh.

| | netssh, tunnel | native, tunnel | netssh, loopback | native, loopback |
| --- | --- | --- | --- | --- |
| start a session (median) | 31.6 ms | 25.6 ms | 28.7 ms | 24.1 ms |
| CPU to start a session | 8.4 ms | 2.6 ms | 6.8 ms | 1.1 ms |
| `exec("true")` (median) | 2.52 ms | 2.73 ms | 2.11 ms | 2.19 ms |
| CPU for each exec | 0.66 ms | 0.68 ms | 0.39 ms | 0.33 ms |
| download, one session | 258 MiB/s | 294 MiB/s | 362 MiB/s | 633 MiB/s |
| upload, one session | 217 MiB/s | 184 MiB/s | 283 MiB/s | 321 MiB/s |
| 8 threads: exec | 1034 /s | 1373 /s | 1279 /s | 1521 /s |
| 8 threads: CPU for each exec | 0.58 ms | 0.27 ms | 0.46 ms | 0.23 ms |
| 8 threads: download in all | 236 MiB/s | 338 MiB/s | 173 MiB/s | 1080 MiB/s |

For reference:

- `bench/bench.rb`, which has two sallyport tunnels and no SSH, moves
  271 MiB/s on this machine.
- OpenSSH's own client downloads 1 GiB on loopback in 1.3 s
  (790 MiB/s) with aes128-gcm, and in 1.8 s with chacha20-poly1305.
- Ruby 3.3.6 without YJIT and Net::SSH chooses aes256-ctr (its OpenSSL
  3.0 build does not give chacha20-poly1305 to Net::SSH). Through the
  tunnel it gets 140 MiB/s each way.

## What the numbers say

1. **The time to start a session and to run a command is the server's.**
   On loopback the client uses 1 to 7 ms of CPU of a 24 to 29 ms start,
   and 0.3 to 0.4 ms of a 2.1 ms exec. sshd forks sshd-session, and
   the shell forks the command. A faster client saves no more than its
   own CPU. Rust saves 4 to 6 ms of CPU for each session start.
2. **Through the tunnel, the tunnel is the limit for one session, not
   SSH.** Both clients get 180 to 300 MiB/s, near the 271 MiB/s of
   `bench.rb`. During a download the machine is only 63% busy and no
   thread is at 100%: the tunnel's thread is at about 50%, sshd at 40%,
   and wireguard-go spreads over many threads. So the limit is how the
   threads hand the bytes on (buffers, windows and wakeups), and not the
   cipher. To make one session faster through a tunnel, work on the
   tunnel first.
3. **Net::SSH is limited by one Ruby thread.** On loopback it holds one
   CPU at 100% for 280 to 360 MiB/s. With 8 sessions at once it gets no
   more (173 to 236 MiB/s in all), because all of them share the GVL.
   The Rust client does its cryptography outside the GVL, so 8 sessions
   get 1080 MiB/s on loopback and 338 MiB/s through the tunnel.
4. **The Rust client uses half the CPU for each command when many
   sessions are busy** (0.27 ms against 0.58 ms through the tunnel), and
   a third of the CPU to start a session.
5. **Net::SSH's knobs do not help.** aes128-gcm is about as fast as its
   default chacha20-poly1305. A window of 16 MiB is slower than the
   default of 2 MiB, with aes128-gcm (105 MiB/s against 237 MiB/s through the tunnel, and
   204 against 349 on loopback), and a packet of 256 KiB is refused.
6. russh's upload of one session is slower than its download (184 and
   321 MiB/s, at 70 to 80% of a CPU). Net::SSH's upload is faster
   through the tunnel. That was not looked into.

## So, which way

- If the work is many short commands to many hosts, a Rust client saves
  CPU and GVL time (about 4 to 6 ms for each new session, and half of
  the CPU of each command), but the latency stays that of sshd.
- If the work is large transfers, a Rust client helps only when several
  run at once, or when the tunnel is faster. The tunnel is the next
  thing to make faster.
- A client in Rust adds russh, tokio and aws-lc-rs (a C build with
  cmake) to the gem. A smaller step is to keep the client out of the
  tunnel's library, as here, in a library of its own.

Not done here, and worth doing next:

- Find why one connection through the tunnel stops at about 270 MiB/s
  when the CPUs are not full.
- Check the host key in the Rust client, give it timeouts, and test it
  against the fixtures in CI.
- Run the SSH client on the tunnel's own thread, on smoltcp's socket, so
  that its bytes skip the socket pair. That removes one copy and two
  wakeups for each read, but puts SSH into the event loop.

## How to run it

```sh
mise use conda:openssh conda:ruby@4.0          # sshd and Ruby, from conda-forge
gem install net-ssh x25519 ed25519 bcrypt_pbkdf fiddle
useradd -r -d /var/empty -s /usr/sbin/nologin sshd; mkdir -p /var/empty
rake compile                                   # with the feature "ssh"
go build -C bench/support/sshpeer -o ../../../tmp/bin/sshpeer .
sudo env "PATH=$PATH" ruby --yjit bench/ssh.rb netssh tunnel 256
sudo env "PATH=$PATH" ruby --yjit bench/ssh.rb native tunnel 256
```

The conda Ruby builds native gems with `x86_64-conda-linux-gnu-cc`.
Where that compiler is not installed, a link of that name to gcc on PATH
is enough.
