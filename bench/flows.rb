# frozen_string_literal: true

# This prints how many SSH sessions one process can keep through one
# tunnel when each carries little: a short command every PERIOD seconds,
# as Ubicloud's monitor sends a pulse to each host. The server is
# bench/support/lightsshd behind wireguard-go and the kernel's TCP, in a
# network namespace that bench/support/sshpeer makes, so it takes root
# and /dev/net/tun.
#
#   ruby bench/flows.rb CLIENT MODEL SESSIONS [PERIOD] [SECONDS]
#
# CLIENT is netssh, for Net::SSH, or native, for ext/sallyport/src/ssh.rs.
# MODEL is how Ruby drives the sessions:
#
#   pool  THREADS threads (32, as the monitor's max_health_monitor_threads)
#         take the sessions that are due from a queue, and run each
#         command to its end, as MonitorResourceType's workers do.
#   loop  one thread starts each command when it is due, and waits for
#         all of them in one IO.select (native only).
#
# A session's next command is due PERIOD seconds (5) after its last one
# ended, as MonitorRunner#enqueue has it. The run lasts SECONDS (30)
# after every session is open. It prints how late commands started,
# how long they took, and what the process spent.
#
# Build the fixtures first:
#
#   go build -C bench/support/sshpeer -o ../../../tmp/bin/sshpeer .
#   go build -C bench/support/lightsshd -o ../../../tmp/bin/lightsshd .

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "sallyport"
require "tmpdir"
require "etc"

client_kind, model = ARGV.fetch(0), ARGV.fetch(1)
sessions_wanted = Integer(ARGV.fetch(2))
period = Float(ARGV.fetch(3, "5"))
seconds = Float(ARGV.fetch(4, "30"))
threads = Integer(ENV.fetch("THREADS", "32"))
timeout = Float(ENV.fetch("CMD_TIMEOUT", "30"))
$stdout.sync = true

def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

def cpu_seconds
  t = Process.times
  t.utime + t.stime
end

def rss_mib = File.read("/proc/self/status")[/VmRSS:\s+(\d+)/, 1].to_i / 1024.0

def fds = Dir.children("/proc/self/fd").size

# The CPU seconds of each thread of a process, by the thread's name.
def thread_cpu(pid = "self")
  Dir["/proc/#{pid}/task/*/stat"].each_with_object(Hash.new(0.0)) do |stat, sum|
    text = File.read(stat)
    name = text[/\((.*)\)/, 1]
    fields = text[text.rindex(")") + 2..].split
    sum[name] += (fields[11].to_i + fields[12].to_i) / 100.0
  rescue Errno::ENOENT
    nil
  end
end

def process_cpu(pid)
  fields = File.read("/proc/#{pid}/stat").then { |t| t[t.rindex(")") + 2..].split }
  (fields[11].to_i + fields[12].to_i) / 100.0
end

# The pids of a process and of each of its descendants.
def tree(pid)
  children = File.read("/proc/#{pid}/task/#{pid}/children").split.map(&:to_i) rescue []
  [pid, *children.flat_map { tree(it) }]
end

Process.setrlimit(:NOFILE, Process.getrlimit(:NOFILE)[1])

peer = File.expand_path("../tmp/bin/sshpeer", __dir__)
server = File.expand_path("../tmp/bin/lightsshd", __dir__)
abort "build #{peer} and #{server}: see the top of this file" unless File.executable?(peer) && File.executable?(server)
keygen = ENV["PATH"].split(":").map { File.join(it, "ssh-keygen") }.find { File.executable?(it) } or abort "no ssh-keygen"

dir = Dir.mktmpdir("sallyport-flows")
at_exit { FileUtils.rm_rf(dir) }
system(keygen, "-q", "-t", "ed25519", "-N", "", "-f", "#{dir}/id", exception: true)
key = File.read("#{dir}/id")

# TUNNELS (1) tunnels, each with an engine thread of its own and a peer
# and server of its own. The sessions take them in turn.
links = Array.new(Integer(ENV.fetch("TUNNELS", "1"))) do |i|
  tunnel_key, their_key = Sallyport.private_key, Sallyport.private_key
  tunnel = Sallyport::Tunnel.new(
    private_key: tunnel_key, addresses: ["10.7.0.1", "fd07::1"],
    peers: [{public_key: Sallyport.public_key(their_key), allowed_ips: ["10.7.0.2/32", "fd07::2/128"]}]
  )
  said, says = IO.pipe
  pid = spawn(peer, their_key, Sallyport.public_key(tunnel_key), "127.0.0.1:#{tunnel.listen_port}",
              server, "[::]:22", "#{dir}/id.pub", "#{dir}/hostkey#{i}.pub", out: says, err: "#{dir}/log#{i}")
  says.close
  ready = said.gets if said.wait_readable(10)
  abort "the sshpeer did not come up:\n#{File.read("#{dir}/log#{i}")}" unless ready&.start_with?("ready")
  at_exit do
    Process.kill(:TERM, pid)
    Process.wait(pid)
  end
  sleep 0.01 until tunnel.peers.first.alive?
  [tunnel, ready.end_with?("6\n") ? "fd07::2" : "10.7.0.2", pid]
end
peer_pids = links.map(&:last)
turn = 0
next_link = -> { links[(turn += 1) % links.size] }
sleep 0.3

# Each client is three calls: open a session, start a command, and say
# whether a command has ended and how.
case client_kind
when "netssh"
  require "net/ssh"
  require "logger"
  abort "Net::SSH has no loop here: its sessions want a thread each to run them" if model == "loop"
  # Sshable's COMMON_SSH_ARGS, with the tunnel for the proxy.
  netssh_args = {non_interactive: true, timeout: 10, user_known_hosts_file: [], global_known_hosts_file: [],
                 verify_host_key: :never, keys: [], key_data: [key], use_agent: false,
                 keepalive: true, keepalive_interval: 3, keepalive_maxcount: 5, logger: Logger.new(File::NULL)}
  open_session = lambda do
    tunnel, host, = next_link.call
    Net::SSH.start(host, "rhizome", **netssh_args, proxy: tunnel)
  end
  # Sshable#cmd: a channel, exec, stdin and its end, and a loop on the
  # session until the channel ends or the deadline passes.
  run_command = lambda do |session, command|
    out, code = +"", nil
    deadline = now + timeout
    ch = session.open_channel do |c|
      c.exec(command) do |_, _|
        c.on_data { |_, d| out << d }
        c.on_extended_data { |_, _, _| nil }
        c.on_request("exit-status") { |_, d| code = d.read_long }
        c.on_request("exit-signal") { |_, _| nil }
        c.send_data(nil)
        c.eof!
      end
    end
    session.loop { ch.active? && now < deadline }
    ch.close
    code == 0 && out == "up\n"
  end
when "native"
  require "sallyport/ssh"
  # HUB=1 has all sessions tell one descriptor what happens to them,
  # which takes 2 descriptors a session in place of 4.
  hub = Sallyport::SSH::Hub.new if ENV["HUB"] == "1"
  open_session = lambda do
    tunnel, host, = next_link.call
    # MEM=1 opens the session through the tunnel with no descriptor
    # between them (the pair is in memory).
    if ENV["MEM"] == "1"
      next Sallyport::SSH.new(tunnel, "rhizome", keys: [key], verify: :never, host:,
                              keepalive_interval: Integer(ENV.fetch("KEEPALIVE", "3")), hub:)
    end
    socket = tunnel.connect(host, 22, timeout: 10)
    # KEEPALIVE is the seconds of quiet before a keepalive (3, as in
    # Sshable), or 0 for none. Net::SSH sends them only while its loop
    # runs, so a monitor's idle session sends none.
    Sallyport::SSH.new(socket, "rhizome", keys: [key], verify: :never,
                       keepalive_interval: Integer(ENV.fetch("KEEPALIVE", "3")), hub:).tap { socket.close }
  end
  run_command = ->(session, command) { session.cmd(command, timeout:) == "up\n" rescue false }
else
  abort "CLIENT is netssh or native"
end

puts "#{client_kind}#{" hub" if ENV["HUB"] == "1"}#{" mem" if ENV["MEM"] == "1"} #{model}#{", #{links.size} tunnels" if links.size > 1}, #{sessions_wanted} sessions, a command each every #{period} s, #{RUBY_DESCRIPTION}"

# Opening. Net::SSH's start waits, so threads open in parallel. The
# native client opens without waiting, and as many handshakes as
# OPENING says (256) are in flight.
cpu, start = cpu_seconds, now
sessions = []
case client_kind
when "netssh"
  queue = Queue.new
  sessions_wanted.times { queue << it }
  queue.close
  mutex = Mutex.new
  Array.new([threads, 64].max) do
    Thread.new do
      while queue.pop
        s = open_session.call
        mutex.synchronize { sessions << s }
      end
    end
  end.each(&:join)
else
  opening = Integer(ENV.fetch("OPENING", "256"))
  pending = []
  until sessions.size == sessions_wanted
    pending << open_session.call while pending.size < opening && sessions.size + pending.size < sessions_wanted
    ready, = IO.select(pending.map(&:io), nil, nil, 15)
    abort "no session opened or failed in 15 s" unless ready
    pending.delete_if do |s|
      next false unless ready.include?(s.io)
      next false unless s.events && s.open? || !s.live?

      s.open # raises the reason if it failed
      sessions << s
      true
    end
  end
end
took = now - start
puts format("open        %d sessions in %.1f s, %.2f ms of CPU each, %.0f MiB of RSS, %d descriptors, %d threads",
            sessions.size, took, (cpu_seconds - cpu) / sessions.size * 1e3, rss_mib, fds, Thread.list.size)

# The steady state. Each session's first command is due at a time spread
# over the first period, as MonitorRunner#initial_scan spreads them.
late, took_each, failed = [], [], 0
done = 0
stats_lock = Mutex.new
record = lambda do |due, started, ended, ok|
  stats_lock.synchronize do
    late << started - due
    took_each << ended - started
    failed += 1 unless ok
    done += 1
  end
end
t0 = now + 0.5
due = sessions.each_with_index.map { |s, i| [t0 + period * i / sessions.size, s] }
stop_at = t0 + period + seconds
measure_from = t0 + period
cpu = threads_cpu = peer_cpu = nil
mark = lambda do
  cpu = cpu_seconds
  threads_cpu = thread_cpu
  peer_cpu = peer_pids.sum { tree(it).sum { process_cpu(it) } }
  stats_lock.synchronize { late.clear; took_each.clear; failed = 0; done = 0 }
end

case model
when "pool"
  submit = Queue.new
  finished = Queue.new
  workers = Array.new(threads) do
    Thread.new do
      while (job = submit.pop)
        at, session = job
        started = now
        ok = begin
          run_command.call(session, "echo up")
        rescue
          false
        end
        ended = now
        record.call(at, started, ended, ok)
        finished << [ended + period, session]
      end
    end
  end
  # The main thread is MonitorRunner#run: it submits what is due, and
  # sleeps until the next is.
  queue = due.sort_by(&:first)
  marked = false
  while (t = now) < stop_at
    unless marked || t < measure_from
      mark.call
      marked = true
    end
    while (f = finished.pop(timeout: 0))
      queue << f
    end
    queue.sort_by!(&:first)
    submit << queue.shift while queue.first && queue.first[0] <= t
    wait = queue.first ? queue.first[0] - now : 0.05
    finished_one = finished.pop(timeout: [[wait, 0].max, 0.05].min)
    queue << finished_one if finished_one
  end
  submit.close
  workers.each(&:join)
when "loop"
  abort "the loop is for the native client" unless client_kind == "native"
  loop = Sallyport::SSH::Loop.new
  inflight = Integer(ENV.fetch("INFLIGHT", "256"))
  queue = due.sort_by(&:first)
  marked = false
  while (t = now) < stop_at || loop.size.positive?
    unless marked || t < measure_from
      mark.call
      marked = true
    end
    # No more than INFLIGHT commands (256) at once: each holds 2
    # descriptors, and a loop that starts all that are due while the
    # tunnel is behind would run out of them.
    while t < stop_at && queue.first && queue.first[0] <= t && loop.size < inflight
      at, session = queue.shift
      started = now
      loop.add(session.exec("echo up"), started + timeout) do |c|
        ended = now
        record.call(at, started, ended, c.exit_code == 0 && c.stdout == "up\n")
        # Insert the session again in order of its next time.
        next_at = ended + period
        i = queue.bsearch_index { it[0] > next_at } || queue.size
        queue.insert(i, [next_at, session])
      end
    end
    # A full loop waits for a command to end, which wakes it.
    wait = queue.first && loop.size < inflight ? [queue.first[0] - now, 0].max : 0.05
    loop.run_once([wait, 0.05].min)
  end
else
  abort "MODEL is pool or loop"
end

span = now - (measure_from)
spent = thread_cpu.to_h { |name, sum| [name, sum - threads_cpu.fetch(name, 0)] }
pct = ->(xs, q) { xs.empty? ? Float::NAN : xs.sort[(xs.size - 1) * q / 100] * 1e3 }
puts format("commands    %.0f/s of %.0f/s wanted, %d failed", done / span, sessions.size / period, failed)
puts format("late        %.1f ms at the median, %.1f ms at the 99th percentile, %.1f ms at the most",
            pct.(late, 50), pct.(late, 99), pct.(late, 100))
puts format("took        %.1f ms at the median, %.1f ms at the 99th percentile, %.1f ms at the most",
            pct.(took_each, 50), pct.(took_each, 99), pct.(took_each, 100))
puts format("cpu         %.0f%% of a CPU in this process, %.0f%% in the peer and server; %.0f MiB of RSS, %d descriptors",
            (cpu_seconds - cpu) / span * 100, (peer_pids.sum { tree(it).sum { process_cpu(it) } } - peer_cpu) / span * 100,
            rss_mib, fds)
puts "threads     " + spent.sort_by { -it[1] }.first(4).map { |n, s| format("%s %.0f%%", n, s / span * 100) }.join(", ")
links.each { it[0].close(linger: 0) }
