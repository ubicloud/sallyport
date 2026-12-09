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

## What has no answer yet

- Ractors. Fiddle refuses to run outside the main Ractor (its
  `Fiddle::Handle` is marked unsafe), so a Ractor cannot call the
  library. A Ractor could take the descriptors that the main Ractor
  makes, and do the waiting and reading, but that is not built. Net::SSH
  does not run in a Ractor either: it keeps state in class-level
  instance variables (`Prompt.default`, `HMAC::Abstract.etm`, and
  more), which a Ractor other than the main one may not set.
- Certificates of hosts and users, agent forwarding, and a PTY. Ubicloud
  uses none of them in Sshable.
