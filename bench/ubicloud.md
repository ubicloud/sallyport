# What Ubicloud asks of SSH, and how the Rust client does it

Ubicloud runs its commands on hosts with Net::SSH, in `Sshable`
(`model/sshable.rb`), and keeps a session open to each host in its
monitor (`lib/monitorable_resource.rb`, `lib/monitor_resource_type.rb`,
`lib/monitor_runner.rb`, `bin/monitor`). Its strands run in the threads
of `scheduling/dispatcher.rb`. Each of these takes a care with sessions,
select loops, timeouts or threads. This file lists each care, with the
line where Ubicloud takes it, and says how the experimental client in
`ext/sallyport-ssh` and `lib/sallyport/ssh.rb` deals with it, and which
test of `test/test_ssh.rb` holds it to that.

The lines are of ubicloud/ubicloud at commit `4670176` (2026-12-09).
The lines of this repository are of the commit that adds this file.

## The design, in one paragraph

No call of the client waits for the server. A session, a command and a
forward are each a descriptor, and what happens arrives on it as
messages: on a session's, that it opened or why not, that the server
proved new host keys, and that it ended; on a command's, its standard
output and standard error, its exit status or signal, and its end. So
Ruby waits for SSH as it waits for any socket: with `wait_readable` and
a deadline, or in `IO.select` with others, in a thread that
`Thread#kill` can reach. Closing a descriptor ends what it stands for.
The protocol and its cryptography run on two threads of tokio, which
never take the GVL. This is the design of sallyport's own C ABI, carried
on to SSH.

## Commands (`Sshable#cmd`)

| Ubicloud | What it does | The Rust client | Test |
| --- | --- | --- | --- |
| `sshable.rb:126-147` | Opens a channel, execs, collects stdout and stderr apart, takes `exit-status` and `exit-signal` | Messages `1`, `2`, `X`, `G` on the command's descriptor (`lib.rs` `run_exec`); `Command#output` | `test_a_command_gives_its_output`, `test_a_command_that_fails_raises_with_its_code_and_both_outputs`, `test_a_signal_raises_a_timeout_that_names_it` |
| `sshable.rb:144-145` | Sends stdin, then `eof!` | `Command#input` writes it without waiting, in messages of 32 KiB, then shuts the descriptor for writing; the library sends EOF | `test_input_goes_to_a_command_and_ends` |
| `sshable.rb:192`, `:40-62` | `SshError` with exit code, `SshTimeout` with no code, message names the signal | `CommandError`, `CommandTimeout`, same attributes and same messages (`ssh.rb` `CommandError`) | as above |
| `sshable.rb:107-118` | The deadline is the strand's apoptosis time less 2 s, clamped to 1..`MAX_TIMEOUT` (81 s), plus 0.5 s | `cmd(timeout:)` and `Command#value(deadline)` take a deadline on the monotonic clock. Sshable's arithmetic stays Sshable's: it passes the result | `test_a_deadline_ends_a_command_and_leaves_the_session` |
| `sshable.rb:443-449` | `channel_wait`: loops on the session until the channel ends or the deadline, then `ch.close` | `Command#value` waits on the descriptor until the deadline, then closes it. The library sees the close (`Seq::closed`, at most 200 ms later) and closes the channel. The session goes on | same |
| `sshable.rb:443-446` | The loop uses `Time.now` | The client uses `CLOCK_MONOTONIC`, which a change of the wall clock does not move | — |
| `sshable.rb:147-152` | Any exception invalidates the cached session | `cmd` closes the command in `ensure`; a session that ended reads as not `live?`, and its errors are `ConnectionError`s, which a cache would drop | `test_a_session_that_the_server_ends_is_not_live` |
| `dispatcher.rb:535`, `:488-500` | A strand that overruns its lease kills the process (apoptosis); Timeout and `Thread#kill` may cut a command | A command cut by an exception from another thread is closed in `cmd`'s `ensure`; its channel and task go | `test_a_thread_that_is_killed_closes_its_command` |
| `net_ssh.rb:14` | The web process may not SSH | Not the client's business: the same guard fits around `Sallyport::SSH.new` | — |

## Sessions (`Sshable#connect`, `#start_fresh_session`)

| Ubicloud | What it does | The Rust client | Test |
| --- | --- | --- | --- |
| `sshable.rb:236` (`timeout: 10`) | Bounds the start of a session | `timeout:` bounds the handshake and the authentication in the library (`tokio::time::timeout`, `lib.rs` `open`); `Session#open(deadline)` bounds Ruby's wait too. The TCP connect is `Tunnel#connect(timeout:)` | `test_a_server_that_says_nothing_is_given_up` |
| `sshable.rb:225-230` | `NodelaySocket`: TCP_NODELAY, or Net::SSH waits on Nagle for each small packet | A connection of the tunnel is a Unix socket, which has no Nagle. On a kernel TCP socket, set TCP_NODELAY before handing it over (bench/ssh.rb found 40 ms per command without it) | — |
| `sshable.rb:239` | `keepalive_interval: 3, keepalive_maxcount: 5` | The same two settings, done by russh on its own timer, whether or not Ruby is in a loop. Net::SSH sends a keepalive only while Ruby runs the session's loop, so the monitor's idle sessions send none; these do | `test_a_server_that_stops_answering_ends_the_session` |
| `sshable.rb:65-69`, `:310` | Two private keys, so that one can be rotated; Net::SSH tries each | `keys:` takes any number, tried in turn | `test_each_key_is_tried_in_turn` |
| `sshable.rb:293-317` | `KnownHosts` from the database; `:accept_new` with none, `:always` with some; a new key is added | `known_hosts:` and `verify:` with the same meanings. `host_key` and `new_host_key` say what to add | `test_a_new_host_key_is_taken_and_told`, `test_a_host_key_that_is_not_known_is_refused` |
| `sshable.rb:338-436` | `check_for_new_host_keys`: takes `hostkeys-00@openssh.com`, pages if no announced key is known, asks `hostkeys-prove-00@openssh.com`, adds those proven | The library does both steps on every session, on a task of its own, and tells Ruby `host_keys_matched` and `proven_host_keys`. Sshable would page when `host_keys_matched` is false | `test_openssh_announces_and_proves_its_host_keys` |
| `sshable.rb:246-283` | A cache of sessions per thread (per fiber), keyed by host and user | Kept as it is: a session is an object that any thread may use. Commands on one session may run at once, from any threads | `test_one_loop_runs_many_commands_with_deadlines` |
| `sshable.rb:285-291` | `live_session?`: `process(0)`, which reads and handles what has arrived | `live?` reads only the session's descriptor without waiting; the library has handled the protocol already | `test_a_session_that_the_server_ends_is_not_live` |
| `sshable.rb:263-276` | A lock on the host (`flock` in `/dev/shm`) for a session that wants to be alone | A command like any other | — |
| `dispatcher.rb:567-577` | Closes each cached session after a strand's run, to free the descriptors | `Session#close` | — |
| `sshable.rb:17-28` | The errors that mean "reconnect" | `ConnectionError` and its kinds: `ConnectionTimeout`, `HostKeyMismatch`, `AuthenticationFailed`, `Disconnect` | the tests above |

## The monitor

| Ubicloud | What it does | The Rust client | Test |
| --- | --- | --- | --- |
| `monitor_resource_type.rb:21-60`, `config.rb:70` | 32 threads (30 workers) take resources from a `SizedQueue` and each runs a pulse to its end | `bench/flows.rb pool` does the same. `bench/flows.rb loop` runs every pulse from one thread with one `IO.select` (`SSH::Loop`) | the numbers below |
| `monitorable_resource.rb:65-80` | A pulse that reads a forwarded socket needs a thread that runs `ssh_session.loop(0.01)`: Ruby wakes 100 times a second for each such session, and takes the GVL each time | `forward_listen` listens and forwards in the library. Ruby runs no loop, and nothing wakes while nothing passes | `test_a_forward_carries_a_stream` |
| `postgres_server.rb:471`, `minio_server.rb:62`, `victoria_metrics_server.rb:36` | `forward.local_socket` and `forward.local`, to a Unix socket or a TCP port behind the host | `forward_listen(path, path:)` and `forward_listen(path, host:, port:)`; `forward(...)` for one stream | same |
| `monitorable_resource.rb:85-115` | A stale session: on `IOError "closed stream"` or `ECONNRESET` more than 8 s after the last pulse, `shutdown!`, a new session, one retry | A dead session says so on its descriptor, whatever the reason, and `live?` is false. So the check before a pulse finds it, without an exception to sort out | `test_a_session_that_the_server_ends_is_not_live` |
| `monitorable_resource.rb:73`, `metrics_target_resource.rb:80` | `shutdown!` then `close`, to drop a session at once | `close` drops it at once: the library sends a disconnect and lets the socket go | — |
| `monitorable_resource.rb:10`, `:162-182` | Pages after 5 minutes of failures to open | Unchanged: the failures are `ConnectionError`s | — |
| `monitor_resource_type.rb:82-97`, `bin/monitor:33` | Logs a pulse stuck for 120 s | Unchanged. A pulse of `cmd(timeout:)` cannot stick longer than its deadline, and the session's keepalive ends a dead server within 15 s | — |
| `monitor_runner.rb:44-58` | Spreads the first pulses over a third of the scan, against a thundering herd | `bench/flows.rb` spreads them over the first period. Opening needs no spreading for the client's sake: one thread opens 256 at a time without waiting | — |
| `monitor_runner.rb:199` | Sleeps with a timed pop, so that a shutdown wakes it at once | `SSH::Loop#run_once(wait)` returns at the nearest deadline or event | — |

## How many quiet sessions one process keeps

`bench/flows.rb` opens N sessions through sallyport tunnels to
`bench/support/lightsshd` (one Go process, a goroutine a session, behind
wireguard-go and the kernel's TCP in a network namespace), and runs
`echo up` on each every 5 s, as the monitor sends a pulse. The numbers
are of the 20 s after the first period, on 4 CPUs, Ruby 4.0 with YJIT.
"Late" is how long after it was due a command started; "took" is from
the start to the outcome. The CPU is of the client process; the peer
and server take about half as much again.

| Client, model | Sessions | Commands/s (wanted) | Late p99 | Took p50 / p99 | Client CPU | Engine thread | RSS | Descriptors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Net::SSH, 32 threads | 1000 | 200 (200) | 1.0 ms | 1.7 / 3.6 ms | 45% | 18% | 99 MiB | 2010 |
| Rust, 32 threads | 1000 | 200 (200) | 0.6 ms | 1.2 / 3.0 ms | 36% | 16% | 169 MiB | 4013 |
| Rust, one loop | 1000 | 200 (200) | 0.2 ms | 1.1 / 2.4 ms | 28% | 16% | 173 MiB | 4013 |
| Net::SSH, 32 threads | 4000 | 798 (800) | 28.6 ms | 6.7 / 31.2 ms | 167% | 81% | 343 MiB | 8010 |
| Rust, 32 threads | 4000 | 799 (800) | 5.2 ms | 4.1 / 13.2 ms | 171% | 85% | 420 MiB | 16013 |
| Rust, one loop | 4000 | 798 (800) | 2.1 ms | 1.9 / 9.5 ms | 90% | 62% | 487 MiB | 16013 |
| Net::SSH, 32 threads | 4800 | 956 (960) | 91.7 ms | 13.3 / 48.2 ms | 180% | 87% | 412 MiB | 9610 |
| Rust, one loop | 4800 | 960 (960) | 0.7 ms | 1.0 / 4.6 ms | 127% | 91% | 548 MiB | 19213 |
| Rust, one loop, hub | 4800 | 958 (960) | 0.6 ms | 1.1 / 4.4 ms | 127% | 92% | 517 MiB | 9615 |
| Net::SSH, 32 threads | 6000 | 1178 (1200) | 414 ms | 22.3 / 57.8 ms | 187% | 91% | 549 MiB | 12010 |
| Net::SSH, 32 threads | 9000 | 966 (1800) | 8613 ms | 26.9 / 93.6 ms | 186% | 97% | 1684 MiB | 18010 |
| Rust, one loop, hub | 9000 | 1722 (1800) | 1803 ms | 0.9 / 76.5 ms | 132% | 96% | 852 MiB | 18015 |
| Rust, one loop, hub, 2 tunnels | 9000 | 1797 (1800) | 1.3 ms | 1.0 / 5.1 ms | 199% | 145% (2 threads) | 900 MiB | 18019 |
| Rust, one loop, hub, 3 tunnels | 9000 | 1799 (1800) | 1.3 ms | 0.8 / 4.1 ms | 199% | 142% (3 threads) | 975 MiB | 18023 |

What the numbers say:

- **The limit is the tunnel's engine thread, for both clients.** Its
  work grows with the number of connections, not only with the
  traffic. At the same 960 commands/s, the engine takes 39% of a CPU
  with 1000 sessions (a command each every 1.04 s) and 91% with 4800
  (each every 5 s). 40 stack samples of the engine at 4800 sessions
  (gdb, no perf in the container) found 19 busy, and of those about 15
  in passes over every connection: smoltcp's egress pass over every
  socket (6), sallyport's linear search for the connection of each
  packet (`tcp.rs` `ingress`, 4 to 6), smoltcp's own linear search for
  the socket of a packet (2), and smoltcp's minimum over every socket's
  timer (`poll_delay`, 2). More tunnels, each with an engine of its own,
  take 9000 sessions at the full rate. A map from a packet's ends to its
  connection would remove sallyport's search; the passes of smoltcp
  need a change to smoltcp, or fewer sockets an interface.
- **Net::SSH falls behind first.** With 32 threads it is late by 92 ms
  at the 99th percentile at 4800 sessions, 414 ms at 6000, and at 9000
  it does about half the commands wanted, while the GVL and the engine
  share the CPU. The Rust client, from one Ruby thread, is late by under
  1 ms at 4800, and with more tunnels at 9000.
- **One loop beats a pool of threads** for the Rust client: half the
  CPU at 4000 sessions (90% against 171%), as no thread wakes to wait.
  Ubicloud's monitor could keep its 32 threads and still gain, as a
  thread that waits on a descriptor holds no GVL.
- **Opening** costs the Rust client 1.0 to 1.7 ms of CPU a session in
  Ruby's process, against 3.7 to 5.9 ms for Net::SSH, and 4800 open in
  6 s from one thread, against 16 s from 64 threads.
- **Descriptors.** The container's hard limit is 20000 (root cannot
  raise it). A tunnel connection is 2 descriptors (Ruby's end and the
  engine's end of the pair). Net::SSH adds none. The Rust client added
  2 for the session's own descriptor; with a hub it adds none, so it
  matches Net::SSH. Each command in flight takes 2 more: a loop that
  starts every command that is due while the engine is behind ran out
  of descriptors at 9000 sessions, so `SSH::Loop` callers must bound
  what is in flight (`bench/flows.rb` takes `INFLIGHT`, 256), as the
  monitor's thread count bounds it.
- **Keepalives** every 3 s on 4800 idle sessions cost the engine almost
  nothing more (92% against 91%). The Rust client sends them whether
  Ruby runs a loop or not; Net::SSH sends them only from its loop, so a
  monitor's idle Net::SSH session sends none, and a dead host is found
  only at its next pulse.
- **Memory**, as RSS over sessions at 4800, is about 110 KiB a session
  with the Rust client and 85 KiB with Net::SSH; both include the
  tunnel's engine. Net::SSH grows to 190 KiB a session at 9000, where
  its work piles up.

## What has no answer yet

- Ractors. Nothing above needs one: the Ruby thread was at most 26% of
  a CPU, with the GVL free while it waits, and the library's work is on
  threads with no GVL. Fiddle refuses to run outside the main Ractor (its
  `Fiddle::Handle` is marked unsafe), so a Ractor cannot call the
  library. A Ractor could take the descriptors that the main Ractor
  makes, and do the waiting and reading, but that is not built. Net::SSH
  does not run in a Ractor either: it keeps state in class-level
  instance variables (`Prompt.default`, `HMAC::Abstract.etm`, and
  more), which a Ractor other than the main one may not set.
- Certificates of hosts and users, agent forwarding, and a PTY. Ubicloud
  uses none of them in Sshable.
