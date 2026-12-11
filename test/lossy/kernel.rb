# frozen_string_literal: true

# A tunnel against the TCP of the Linux kernel, through a path that loses,
# duplicates, reorders, delays and blackholes datagrams.
#
#   sudo env "PATH=$PATH" ruby -w -Ilib test/lossy/kernel.rb SEED [ROUNDS] [LOGDIR]
#
# The fixture is tmp/bin/kernelpeer (wireguard-go and Linux's TCP in a
# network namespace), which carries a ring: what is written to a
# connection that the tunnel made to its port 7000 comes back on one that
# the tunnel accepts on 7001. So the kernel is a TCP server and a TCP
# client at once. test/lossy/relay.rb sits between the tunnel's UDP
# socket and the fixture's.
#
# Each round has a seed, from which it picks the path, a hostile period
# and a workload. The path turns clean when the hostile period ends. The
# oracles: what is read is what was written, in order (SHA-256); each
# stream ends as README.md says; each job ends within STALL seconds of
# the path turning clean (or of its idle period); the tunnel's
# connections drain to 0; the kernel's sockets leave every state but
# LISTEN and TIME-WAIT; the process has the descriptors and threads that
# it had before. A broken oracle prints a line that begins with FINDING
# and names the round's seed and parameters; LOSSY_ROUND=SEED replays one
# round (the choices, though not their timing).

require "sallyport"
require "digest"
require "socket"
require "io/wait"
require "fileutils"

Thread.report_on_exception = false
ROOT = File.expand_path("../..", __dir__)
KERNELPEER = ENV["KERNELPEER"] || File.join(ROOT, "tmp/bin/kernelpeer")
RELAY = File.expand_path("relay.rb", __dir__)
SEED = Integer(ARGV[0] || 1)
ROUNDS = Integer(ARGV[1] || 1)
LOGDIR = ARGV[2] || File.join(ROOT, "tmp/lossy")
STALL = Float(ENV["LOSSY_STALL"] || 130)
HOSTILE_MAX = Float(ENV["LOSSY_HOSTILE_MAX"] || 60)
SCALE = Float(ENV["LOSSY_SCALE"] || 1)
# The longest outage. One that the hostile period cuts short ends there.
OUTAGE_MAX = Float(ENV["LOSSY_OUTAGE_MAX"] || 15)
FileUtils.mkdir_p(LOGDIR)

def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
$t0 = now
def say(text)
  $stdout.puts "#{Time.now.strftime("%H:%M:%S")} #{text}"
  $stdout.flush
end
$findings = []
def finding(round, kind, text)
  line = "FINDING seed=#{SEED} round=#{round.seed} kind=#{kind} #{text} path=#{round.path_text}"
  $findings << line
  say line
end

def fds = Dir.children("/proc/self/fd").to_h { |fd| [fd, (File.readlink("/proc/self/fd/#{fd}") rescue "?")] }
def fd_kinds(map) = map.values.map { |v| v.sub(/\[\d+\]/, "[]") }.tally
# The tunnel's threads, which are named.
def threads = Dir.children("/proc/self/task").count { |t| (File.read("/proc/self/task/#{t}/comm").strip rescue "") == "sallyport" }

class Mismatch < StandardError; end
class NoAccept < StandardError; end

# A job is one connection round the ring, and what is done with it.
Job = Struct.new(:id, :kind, :args, :start, :quiet, :began, :done, :progress, :error, :client, :server,
                 :connect_s, :notes) do
  def header = format("J%015d", id)
  def touch = self.progress = now
  def text
    sizes = args.map { |k, v| "#{k}=#{v.is_a?(String) || v.is_a?(Array) ? v.size : v.is_a?(Float) ? v.round(2) : v}" }
    "job=#{id} kind=#{kind} #{sizes.join(",")} start=#{start.round(1)}"
  end
end

# Reading and writing that marks the job's progress.
module Io
  module_function

  def write(job, socket, data)
    at = 0
    while at < data.bytesize
      at += socket.write(data.byteslice(at, 65_536))
      job.touch
    end
  end

  def read_exact(job, socket, n)
    got = +""
    while got.bytesize < n
      got << socket.readpartial(n - got.bytesize)
      job.touch
    end
    got
  rescue EOFError
    raise Mismatch, "end of stream after #{got.bytesize} of #{n} bytes"
  end

  # Returns what is read up to the end of the stream.
  def read_all(job, socket)
    got = +""
    loop do
      got << socket.readpartial(65_536)
      job.touch
    end
  rescue EOFError
    got
  end

  def expect(what, want, got)
    return if want == got

    raise Mismatch, "#{what}: #{got.bytesize} bytes #{Digest::SHA256.hexdigest(got)[0, 12]}, " \
                    "want #{want.bytesize} bytes #{Digest::SHA256.hexdigest(want)[0, 12]}" \
                    "#{" (a prefix)" if want.start_with?(got)}"
  end

  # Reads to the end of the stream, with a pause before each of the
  # first reads, of the sizes given.
  def read_slowly(job, socket, pauses, sizes)
    got = +""
    pauses.each_with_index do |pause, i|
      sleep pause
      got << socket.readpartial(sizes[i])
      job.touch
    end
    got << read_all(job, socket)
  rescue EOFError
    got
  end

  # Reads to the end of the stream, where a reset is allowed. Returns
  # what was read.
  def drain(job, socket)
    got = +""
    loop do
      got << socket.readpartial(65_536)
      job.touch
    end
  rescue EOFError, Errno::ECONNRESET => e
    job.notes << "#{e.class.name.split("::").last}@#{got.bytesize}"
    got
  end
end

# What each kind of job does at each end: the end that connected (c) and
# the one that accepted (s). +a+ are its arguments; +d+ data made from
# them.
KINDS = {
  up: {
    c: ->(j, c, a) { Io.write(j, c, a[:d]); c.close_write; Io.expect("client end", "", Io.read_all(j, c)) },
    s: ->(j, s, a) { Io.expect("server read", a[:d], Io.read_all(j, s)) }
  },
  down: {
    c: ->(j, c, a) { Io.expect("client read", a[:d], Io.read_all(j, c)) },
    s: ->(j, s, a) { Io.write(j, s, a[:d]); s.close_write; Io.expect("server end", "", Io.read_all(j, s)) }
  },
  duplex: {
    c: lambda { |j, c, a|
      w = Thread.new { Io.write(j, c, a[:d]); c.close_write }
      Io.expect("client read", a[:e], Io.read_all(j, c))
      w.value
    },
    s: lambda { |j, s, a|
      w = Thread.new { Io.write(j, s, a[:e]); s.close_write }
      Io.expect("server read", a[:d], Io.read_all(j, s))
      w.value
    }
  },
  pingpong: {
    c: lambda { |j, c, a|
      a[:msgs].each do |m|
        Io.write(j, c, [m.bytesize].pack("n") + m)
        Io.expect("reply", Digest::SHA256.digest(m), Io.read_exact(j, c, 32))
      end
      c.close_write
      Io.expect("client end", "", Io.read_all(j, c))
    },
    s: lambda { |j, s, a|
      a[:msgs].each do |m|
        n = Io.read_exact(j, s, 2).unpack1("n")
        got = Io.read_exact(j, s, n)
        Io.expect("message", m, got)
        Io.write(j, s, Digest::SHA256.digest(got))
      end
      Io.expect("server end", "", Io.read_all(j, s))
    }
  },
  small: {
    c: lambda { |j, c, a|
      a[:chunks].each_with_index do |m, i|
        Io.write(j, c, m)
        sleep a[:gaps][i]
      end
      c.close_write
      Io.expect("client end", "", Io.read_all(j, c))
    },
    s: ->(j, s, a) { Io.expect("server read", a[:chunks].join, Io.read_all(j, s)) }
  },
  server_first: {
    c: lambda { |j, c, a|
      Io.expect("client read", a[:e], Io.read_all(j, c))
      Io.write(j, c, a[:d])
    },
    s: lambda { |j, s, a|
      Io.write(j, s, a[:e])
      s.close_write
      Io.expect("server read", a[:d], Io.read_all(j, s))
    }
  },
  close_after_write: {
    c: ->(j, c, a) { Io.write(j, c, a[:d]) },
    s: ->(j, s, a) { Io.expect("server read", a[:d], Io.read_all(j, s)) }
  },
  # The end that accepted closes with bytes unread. The other end may see
  # the end of its stream or a reset, and its write may fail; each must
  # end.
  unread_s: {
    c: lambda { |j, c, a|
      w = Thread.new do
        Io.write(j, c, a[:d])
      rescue Errno::EPIPE, Errno::ECONNRESET => e
        j.notes << "write #{e.class.name.split("::").last}"
      end
      got = Io.drain(j, c)
      Io.expect("client read", "", got)
      w.value
    },
    s: ->(j, s, a) { Io.expect("server read", a[:d][0, a[:r]], Io.read_exact(j, s, a[:r])) }
  },
  unread_c: {
    c: ->(j, c, a) { Io.expect("client read", a[:d][0, a[:r]], Io.read_exact(j, c, a[:r])) },
    s: lambda { |j, s, a|
      w = Thread.new do
        Io.write(j, s, a[:d])
      rescue Errno::EPIPE, Errno::ECONNRESET => e
        j.notes << "write #{e.class.name.split("::").last}"
      end
      got = Io.drain(j, s)
      Io.expect("server read", "", got)
      w.value
    }
  },
  idle: {
    c: lambda { |j, c, a|
      # A wait that the end of the stream cuts short, as a close of the
      # tunnel brings.
      c.wait_readable(a[:idle])
      Io.write(j, c, a[:d])
      Io.expect("reply", a[:e], Io.read_exact(j, c, a[:e].bytesize))
      c.close_write
      Io.expect("client end", "", Io.read_all(j, c))
    },
    s: lambda { |j, s, a|
      Io.expect("server read", a[:d], Io.read_exact(j, s, a[:d].bytesize))
      Io.write(j, s, a[:e])
      Io.expect("server end", "", Io.read_all(j, s))
    }
  },
  # A reader that pauses, so that the window of the end that reads shuts
  # and opens again: smoltcp's when the tunnel reads (slow_up), the
  # kernel's when the kernel's forwarder is held (slow_down).
  slow_up: {
    c: ->(j, c, a) { Io.write(j, c, a[:d]); c.close_write; Io.expect("client end", "", Io.read_all(j, c)) },
    s: ->(j, s, a) { Io.expect("server read", a[:d], Io.read_slowly(j, s, a[:pauses], a[:sizes])) }
  },
  slow_down: {
    c: ->(j, c, a) { Io.expect("client read", a[:d], Io.read_slowly(j, c, a[:pauses], a[:sizes])) },
    s: ->(j, s, a) { Io.write(j, s, a[:d]); s.close_write; Io.expect("server end", "", Io.read_all(j, s)) }
  },
  # The end that connected shuts its reading, writes, ends its stream and
  # closes. What the other end sends it stays in the tunnel, and the
  # close may reset the kernel. So the other end reads a prefix of what
  # was written, and its write may fail; each must end.
  close_read: {
    c: lambda { |j, c, a|
      c.close_read
      Io.write(j, c, a[:d])
      c.close_write
      sleep a[:linger]
    },
    s: lambda { |j, s, a|
      w = Thread.new do
        Io.write(j, s, a[:e])
        s.close_write
      rescue Errno::EPIPE, Errno::ECONNRESET => e
        j.notes << "write #{e.class.name.split("::").last}"
      end
      got = Io.drain(j, s)
      Io.expect("server read", a[:d][0, got.bytesize], got)
      j.notes << "short" if got.bytesize < a[:d].bytesize
      w.value
    }
  }
}.freeze

# LOSSY_KINDS=a,b limits the jobs to those kinds, and LOSSY_BURST=0 has
# no burst of connections.
KIND_MIX = (ENV["LOSSY_KINDS"]&.split(",")&.map(&:to_sym) ||
            %i[up down duplex pingpong small server_first close_after_write unread_s unread_c idle up down
               slow_up slow_down close_read]).freeze

# Each round has a tunnel, a fixture and a relay of its own.
class Round
  attr_reader :seed, :path_text

  def initialize(seed)
    @seed = seed
    @rng = Random.new(seed)
    @dir = File.join(LOGDIR, "r#{seed}")
    FileUtils.mkdir_p(@dir)
    # A queue for each job, made before any thread looks for it.
    @pending = {}
    @lock = Mutex.new
  end

  def r(range) = @rng.rand(range)

  # The path of the hostile period, and the times of its outages.
  def pick_path
    loss = [0.0, r(0.0..0.05), r(0.0..0.15), r(0.0..0.30)].sample(random: @rng)
    both = {drop: loss, dup: [0.0, r(0.0..0.1)].sample(random: @rng),
            reorder: [0.0, r(0.0..0.3)].sample(random: @rng), rdelay: r(0.002..0.1),
            delay: r(0.0..0.02), jitter: r(0.0..0.02)}
    if r(1.0) < 0.3
      both[:rate] = r(1e6..2e7).round
      both[:qmax] = r(0.02..0.3)
    end
    ab = both.dup
    ba = both.dup
    # At times one direction is worse.
    (r(2).zero? ? ab : ba)[:drop] = r(0.0..0.30) if r(1.0) < 0.3
    @hostile = r(15.0..HOSTILE_MAX)
    @outages = Array.new([0, 0, 1, 2, 3].sample(random: @rng)) do
      [r(0.0..@hostile), %w[ab ba both].sample(random: @rng), r(0.5..OUTAGE_MAX)]
    end
    @ab, @ba = ab, ba
    @path_text = "hostile=#{@hostile.round(1)} ab=#{fmt(ab)} ba=#{fmt(ba)} " \
                 "outages=#{@outages.map { |at, d, len| "#{at.round(1)}:#{d}:#{len.round(1)}" }.join(";")}"
  end

  def fmt(h) = h.map { |k, v| "#{k}:#{v.is_a?(Float) ? v.round(3) : v}" }.join(",")

  def bytes(n) = @rng.bytes(n)

  def size(big)
    loss = [@ab[:drop], @ba[:drop]].max
    cap = (loss < 0.05 ? 4 << 20 : loss < 0.15 ? 512 << 10 : 128 << 10) * SCALE
    big ? r(1..cap.to_i) : r(1..20_000)
  end

  def pick_jobs
    n = r(6..18)
    jobs = Array.new(n) do |i|
      kind = KIND_MIX.sample(random: @rng)
      big = r(1.0) < 0.6
      args = case kind
             when :up, :down, :close_after_write then {d: bytes(size(big))}
             when :duplex, :server_first then {d: bytes(size(big)), e: bytes(size(big))}
             when :pingpong then {msgs: Array.new(r(5..60)) { bytes(r(1..1500)) }}
             when :small then {chunks: Array.new(r(20..400)) { bytes(r(1..64)) }, gaps: nil}
             when :unread_s, :unread_c
               d = bytes(r((64 << 10)..(2 << 20)))
               {d: d, r: r(0..(d.bytesize / 4))}
             when :idle then {idle: r(5.0..100.0), d: bytes(r(1..2000)), e: bytes(r(1..2000))}
             when :slow_up, :slow_down
               n = r(10..40)
               {d: bytes(r((256 << 10)..(3 << 20))), pauses: Array.new(n) { r(0.0..1.5) },
                sizes: Array.new(n) { r(1..65_536) }}
             when :close_read
               {d: bytes(size(big)), e: bytes(r(1..(1 << 20))), linger: r(0.0..5.0)}
             end
      args[:gaps] = Array.new(args[:chunks].size) { [0, 0, r(0.0..0.01)].sample(random: @rng) } if kind == :small
      start = r(0.0..(@hostile * 0.8))
      Job.new(i + 1, kind, args, start, kind == :idle ? start + args[:idle] : start, nil, nil, nil, nil, nil, nil,
              nil, [])
    end
    # At times a burst of connections at once.
    if r(1.0) < 0.5 && ENV["LOSSY_BURST"] != "0"
      at = r(0.0..(@hostile * 0.8))
      r(10..40).times do |k|
        jobs << Job.new(jobs.size + 1, :up, {d: bytes(r(1..20_000))}, at, at, nil, nil, nil, nil, nil, nil, nil,
                        ["burst#{k}"])
      end
    end
    jobs
  end

  def describe(args)
    args.to_h do |k, v|
      [k, case v
          when String then v.bytesize
          when Array then v.size
          when Float then v.round(2)
          else v
          end]
    end
  end

  def run
    fds_before = fds
    threads_before = threads
    pick_path
    @jobs = pick_jobs
    @jobs.each { |job| @pending[job.id] = Queue.new }
    say "round #{@seed} #{@path_text} jobs=#{@jobs.map { |j| j.kind }.tally.map { |k, v| "#{k}:#{v}" }.join(",")}"
    @abrupt = r(1.0) < Float(ENV["LOSSY_ABRUPT"] || 0.15)
    start_world
    begin
      run_jobs
      unless @abrupt
        check_drain
        check_kernel
      end
    ensure
      stop_world
    end
    check_process(fds_before, threads_before)
    say "round #{@seed} done #{summary}"
  end

  def summary
    t = @jobs.map(&:kind).zip(@jobs.map { |j| j.done && j.began ? (j.done - j.began).round(1) : nil })
    slow = t.select { |_, s| s && s > 60 }
    "abrupt=#{@abrupt} ok=#{@jobs.count { |j| j.error.nil? }} errors=#{@jobs.count(&:error)} " \
      "notes=#{@jobs.flat_map(&:notes).grep_v(/^burst/).map { |n| n.sub(/@\d+/, "") }.tally} slow=#{slow}"
  end

  def start_world
    key, their_key = Sallyport.private_key, Sallyport.private_key
    peer = {public_key: Sallyport.public_key(their_key), allowed_ips: ["10.7.0.2/32", "fd07::2/128"]}
    # LOSSY_MTU gives the tunnel an MTU other than the fixture's 1420.
    mtu = ENV["LOSSY_MTU"] && Integer(ENV["LOSSY_MTU"])
    @t = Sallyport::Tunnel.new(private_key: key, addresses: ["10.7.0.1", "fd07::1"], peers: [peer], mtu: mtu,
                               debug: ENV.fetch("LOSSY_DEBUG", "trace=3000"))
    @relay_log = File.join(@dir, "relay.log")
    @relay = IO.popen(["ruby", RELAY, @seed.to_s, @t.listen_port.to_s], "r+", err: [@relay_log, "w"])
    _ra, rb = @relay.gets.split.map(&:to_i)
    @kp_log = File.join(@dir, "kernelpeer.log")
    said, says = IO.pipe
    @kp = Process.spawn({"KERNELPEER_DIAL_TIMEOUT" => "60"}, KERNELPEER, their_key, Sallyport.public_key(key),
                        "127.0.0.1:#{rb}", out: says, err: [@kp_log, "w"], pgroup: true)
    says.close
    ready = said.gets if said.wait_readable(15)
    said.close
    raise "kernelpeer did not come up: #{File.read(@kp_log)}" unless ready&.start_with?("ready")

    @theirs = ready.end_with?("6\n") ? "fd07::2" : "10.7.0.2"
    @listener = @t.listen(7001, backlog: 128)
    deadline = now + 20
    sleep 0.05 until @t.peers.first.alive? || now > deadline
    raise "no handshake through a clean path" unless @t.peers.first.alive?

    @acceptor = Thread.new { accept_loop }
    @fds_started = fds
  end

  def accept_loop
    loop do
      s = @listener.accept
      Thread.new do
        h = s.read(16)
        if h&.start_with?("J")
          q = @pending[Integer(h[1..], 10)]
          q ? q << s : s.close
        else
          s.close
        end
      rescue StandardError
        s.close
      end
    end
  rescue IOError, SystemCallError
    nil
  end

  def namespace
    tid = Dir.children("/proc/#{@kp}/task").find do |task|
      File.readlink("/proc/#{@kp}/task/#{task}/ns/net") != File.readlink("/proc/self/ns/net")
    rescue SystemCallError
      false
    end
    tid && "/proc/#{@kp}/task/#{tid}/ns/net"
  end

  def ss
    ns = namespace or return "(no namespace)"
    IO.popen(["nsenter", "--net=#{ns}", "ss", "-tanoie"], err: [:child, :out], &:read)
  end

  def relay(line)
    @relay.puts(line)
    @relay.flush
  end

  def snapshot(name)
    File.write(File.join(@dir, "#{name}.dump"), (@t.dump rescue "dump: #{$!.inspect}"))
    File.write(File.join(@dir, "#{name}.ss"), ss)
    relay("counts")
    return unless ENV["LOSSY_PRINT"]

    # In CI the log of the job is what is read, so the snapshot goes there.
    say "SNAPSHOT #{name} ss:\n#{File.read(File.join(@dir, "#{name}.ss"))}"
    say "SNAPSHOT #{name} dump (last 400 lines):\n#{File.readlines(File.join(@dir, "#{name}.dump")).last(400).join}"
  end

  def path_schedule
    relay("set ab #{@ab.map { |k, v| "#{k}=#{v}" }.join(" ")}")
    relay("set ba #{@ba.map { |k, v| "#{k}=#{v}" }.join(" ")}")
    events = @outages.map { |at, d, len| [at, "hole #{d} #{len}"] } + [[@hostile, "clean"]]
    events.sort_by(&:first).each do |at, line|
      wait = @began + at - now
      sleep wait if wait.positive?
      relay(line)
    end
    @clean_at = now
  end

  def run_job(job)
    wait = @began + job.start - now
    sleep wait if wait.positive?
    job.began = now
    job.touch
    begin
      job.client = @t.connect(@theirs, 7000, timeout: 60)
    rescue Errno::ETIMEDOUT => e
      job.connect_s = now - job.began
      raise e
    end
    job.connect_s = now - job.began
    Io.write(job, job.client, job.header)
    kind = KINDS.fetch(job.kind)
    server = Thread.new do
      s = @pending[job.id].pop(timeout: 200) or raise NoAccept, "no connection was accepted for the job"
      job.server = s
      kind[:s].(job, s, job.args)
    ensure
      s&.close
    end
    begin
      kind[:c].(job, job.client, job.args)
    ensure
      job.client.close
    end
    server.value
  rescue StandardError => e
    job.error = e
  ensure
    job.done = now
  end

  # The time by which a job must have ended.
  def deadline(job) = [@clean_at, @began + job.quiet].max + STALL

  def run_jobs
    @clean_at = Float::INFINITY
    @began = now
    schedule = Thread.new { path_schedule }
    workers = @jobs.map { |job| Thread.new { run_job(job) } }
    if @abrupt
      # The close comes while the path is hostile, or after it has
      # turned clean.
      wait = @began + r((ENV["LOSSY_CLOSE_AFTER_CLEAN"] ? @hostile + 2 : 1.0)..(@hostile + 30)) - now
      sleep wait if wait.positive?
      linger = [0, 0.5, 1, 2].sample(random: @rng)
      closing = now
      @t.close(linger: linger)
      took = now - closing
      # No connection is accepted after the close.
      @pending.each_value(&:close)
      after = Thread.new { check_kernel_after_close(closing, linger) } if closing > @clean_at + 1
      finding(self, "close-time", "close(linger: #{linger}) took #{took.round(2)} s") if took > linger + 2
      workers.each_with_index do |w, i|
        job = @jobs[i]
        # A job that had not begun is waiting for its time.
        next w.kill if job.began.nil? || job.began > closing
        next if w.join([closing + linger + 15 - now, 0].max)

        finding(self, "hang-after-close", "#{job.text} has not ended #{(now - closing).round(1)} s after the tunnel " \
                                          "closed: #{w.backtrace&.first(3)&.join(" < ")}")
        [job.client, job.server].compact.each { |s| s.close rescue nil }
        w.join(5)
      end
      schedule.kill
      after&.join
      return
    end
    snapped = false
    workers.zip(@jobs).each do |w, job|
      until w.join(1)
        next unless now > deadline(job)

        unless snapped
          snapshot("stall")
          snapped = true
        end
        finding(self, "stall", "#{job.text} #{describe(job.args)} has not ended #{(now - @clean_at).round(1)} s " \
                               "after the path turned clean; last progress #{(now - job.progress).round(1)} s ago " \
                               "client=#{!job.client.nil?} server=#{!job.server.nil?}")
        job.notes << "stalled"
        [job.client, job.server].compact.each { |s| s.close rescue nil }
        w.join(5)
        break
      end
    end
    schedule.join
    @jobs.each { |job| judge(job) }
  end

  def judge(job)
    e = job.error or return
    return if job.notes.include?("stalled")

    where = e.backtrace&.find { |l| l.include?("kernel.rb") }
    clean_for = (job.began + (job.connect_s || 0)) - @clean_at
    case e
    when Errno::ETIMEDOUT
      # A connect may time out on a hostile path. It must not once the
      # path has been clean for most of its time.
      if clean_for > -25
        finding(self, "connect", "#{job.text} connect timed out after #{job.connect_s.round(1)} s; " \
                                 "path clean #{(-clean_for).round(1)} s before the end")
      else
        job.notes << "connect-timeout"
      end
    when NoAccept
      finding(self, "no-accept", "#{job.text} connected in #{job.connect_s&.round(1)} s and no connection arrived")
    else
      finding(self, "error", "#{job.text} #{describe(job.args)} #{e.class}: #{e.message} at #{where} " \
                             "notes=#{job.notes.join(",")}")
    end
  end

  def check_drain
    deadline = now + 75
    sleep 0.2 until (n = @t.connections).zero? || now > deadline
    if n.zero?
      # Every connection has ended and every socket of a job is closed, so
      # the tunnel's thread holds no descriptor for one.
      deadline = now + 5
      sleep 0.1 until fds.size <= @fds_started.size || now > deadline
      live = fds
      return if live.size <= @fds_started.size

      snapshot("fds")
      return finding(self, "fd-leak-live", "#{live.size - @fds_started.size} descriptors more than when the tunnel " \
                                           "started: #{fd_kinds(live).to_a - fd_kinds(@fds_started).to_a}")
    end

    snapshot("drain")
    finding(self, "drain", "#{n} connections left 75 s after every job ended")
  end

  def check_kernel
    deadline = now + 75
    loop do
      out = ss
      left = out.lines.drop(1).reject { |l| l =~ /^(LISTEN|TIME-WAIT)\s/ || !l.match?(/^[A-Z]/) }
      return if left.empty?

      if now > deadline
        File.write(File.join(@dir, "kernel.ss"), out)
        snapshot("kernel")
        finding(self, "kernel-state", "the kernel holds #{left.map { |l| l.split.first }.tally} 75 s after the " \
                                      "tunnel's connections drained")
        return
      end
      sleep 1
    end
  end

  # The close resets each connection that has not ended within the
  # linger. Where the path was clean, the kernel has each reset, and so
  # no connection of the ring is left open, but one that the kernel is
  # still making or that waits in TIME-WAIT.
  def check_kernel_after_close(closing, linger)
    deadline = now + 15
    seen = []
    loop do
      out = ss
      left = out.lines.select { |l| l =~ /^(ESTAB|CLOSE-WAIT|FIN-WAIT-1|FIN-WAIT-2|CLOSING|LAST-ACK)\s/ }
      tally = left.map { |l| l.split.first }.tally
      if seen.last&.last != tally
        seen << [(now - closing).round(1), tally]
        File.write(File.join(@dir, "after-close-#{seen.size}.ss"), out)
      end
      if left.empty?
        return say("round #{@seed} after close(linger: #{linger}) the kernel is clear in " \
                   "#{(now - closing).round(1)} s; #{@jobs.count { |j| j.done.nil? || j.done > closing }} jobs open; " \
                   "#{seen.map { |at, t| "#{at}:#{t}" }.join(" ")}")
      end

      if now > deadline
        File.write(File.join(@dir, "after-close.ss"), out)
        say "SNAPSHOT after-close ss:\n#{out}" if ENV["LOSSY_PRINT"]
        finding(self, "kernel-after-close", "the kernel holds #{left.map { |l| l.split.first }.tally} " \
                                            "#{(now - closing).round(1)} s after close(linger: #{linger}) on a " \
                                            "path clean for #{(closing - @clean_at).round(1)} s")
        return
      end
      sleep 0.5
    end
  end

  def stop_world
    @t.close unless @t.closed?
    @acceptor&.join(5)
    @listener&.close
    @pending.each_value do |q|
      q.close
      q.pop&.close until q.empty?
    end
    begin
      Process.kill("TERM", -@kp)
      Process.wait(@kp)
    rescue SystemCallError
      nil
    end
    @relay.close_write
    unless IO.select([@relay], nil, nil, 5)
      Process.kill("TERM", @relay.pid) rescue nil
    end
    @relay.close
  end

  def check_process(fds_before, threads_before)
    deadline = now + 10
    sleep 0.1 until (fds.size <= fds_before.size && threads <= threads_before) || now > deadline
    after = fds
    if after.size > fds_before.size
      finding(self, "fd-leak", "#{after.size - fds_before.size} descriptors more than before the round: " \
                               "#{fd_kinds(after).to_a - fd_kinds(fds_before).to_a}")
    end
    finding(self, "thread-leak", "#{threads - threads_before} threads more") if threads > threads_before
  end
end

say "lossy kernel seed=#{SEED} rounds=#{ROUNDS} stall=#{STALL} logs=#{LOGDIR}"
pick = Random.new(SEED)
seeds = ENV["LOSSY_ROUND"] ? [Integer(ENV["LOSSY_ROUND"])] : Array.new(ROUNDS) { pick.rand(1 << 31) }
# LOSSY_BUDGET, in seconds, starts no round after that much time.
budget = Float(ENV["LOSSY_BUDGET"] || Float::INFINITY)
seeds.each do |s|
  break if now - $t0 > budget

  Round.new(s).run
rescue StandardError => e
  $findings << "HARNESS round=#{s} #{e.class}: #{e.message}"
  say "HARNESS round=#{s} #{e.class}: #{e.message} #{e.backtrace.first(4).join(" < ")}"
end
say "lossy kernel done findings=#{$findings.size}"
$findings.each { |f| say f }
exit($findings.empty? ? 0 : 1)
