# frozen_string_literal: true

# A UDP relay between a tunnel (A) and a WireGuard peer (B) that loses,
# duplicates, reorders, delays and blackholes datagrams, from a seed.
#
#   ruby relay.rb SEED A_PORT
#
# Prints "RA RB" on stdout: B is to send to RB, and A hears B from RA.
# B's port is learnt from the first datagram that reaches RB. Lines on
# stdin change the path, for one direction (ab is from A to B, ba from B
# to A) or both:
#
#   set ab|ba|both drop=0.1 dup=0.02 reorder=0.2 rdelay=0.05 delay=0.002 jitter=0.004 rate=0 qmax=0.2
#   hole ab|ba|both SECONDS
#   clean
#   counts
#
# rate is in bytes a second (0 is no limit); a datagram that would wait in
# the queue of the rate for more than qmax seconds is dropped. Counts go
# to stderr on "counts" and at the end.

require "socket"

seed, a_port = Integer(ARGV[0]), Integer(ARGV[1])
rng = Random.new(seed)
CLEAN = {drop: 0.0, dup: 0.0, reorder: 0.0, rdelay: 0.0, delay: 0.0, jitter: 0.0, rate: 0.0, qmax: 0.25}.freeze
path = {ab: CLEAN.dup, ba: CLEAN.dup}
holes = {ab: 0.0, ba: 0.0}
# The time at which the queue of the rate empties, for each direction.
busy = {ab: 0.0, ba: 0.0}

ra = UDPSocket.new
ra.bind("127.0.0.1", 0)
rb = UDPSocket.new
rb.bind("127.0.0.1", 0)
b_port = nil
$stdout.puts "#{ra.addr[1]} #{rb.addr[1]}"
$stdout.flush

def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
counts = Hash.new(0)
log = ->(text) { $stderr.puts "relay #{format("%.2f", now)} #{text}" }
log.("seed=#{seed} a=#{a_port} ra=#{ra.addr[1]} rb=#{rb.addr[1]}")

# Kept sorted by release time, then by order of arrival.
queue = []
seq = 0
push = lambda do |at, dir, data|
  seq += 1
  item = [at, seq, dir, data]
  i = queue.bsearch_index { |q| q[0] > at } || queue.size
  queue.insert(i, item)
end

dirs = ->(word) { word == "both" ? %i[ab ba] : [word.to_sym] }
command = lambda do |line|
  words = line.split
  case words[0]
  when "set"
    dirs.(words[1]).each do |d|
      words[2..].each do |kv|
        k, v = kv.split("=")
        raise "unknown parameter #{k}" unless CLEAN.key?(k.to_sym)

        path[d][k.to_sym] = Float(v)
      end
    end
  when "hole"
    t = now + Float(words[2])
    dirs.(words[1]).each { |d| holes[d] = [holes[d], t].max }
  when "clean"
    path = {ab: CLEAN.dup, ba: CLEAN.dup}
    holes = {ab: 0.0, ba: 0.0}
  when "counts"
    log.("counts #{counts.sort.map { |k, v| "#{k}=#{v}" }.join(" ")}")
    return
  else
    raise "unknown command #{line.inspect}"
  end
  log.(line.strip)
end

handle = lambda do |dir, data|
  t = now
  counts[:"#{dir}_in"] += 1
  return counts[:"#{dir}_holed"] += 1 if holes[dir] > t

  p = path[dir]
  return counts[:"#{dir}_dropped"] += 1 if rng.rand < p[:drop]

  copies = rng.rand < p[:dup] ? 2 : 1
  counts[:"#{dir}_duped"] += 1 if copies == 2
  copies.times do
    at = t + p[:delay] + rng.rand * p[:jitter]
    if p[:rate].positive?
      start = [busy[dir], t].max
      if start - t > p[:qmax]
        counts[:"#{dir}_tail"] += 1
        next
      end
      busy[dir] = start + data.bytesize / p[:rate]
      at += busy[dir] - t
    end
    if rng.rand < p[:reorder]
      at += rng.rand * p[:rdelay]
      counts[:"#{dir}_reordered"] += 1
    end
    push.(at, dir, data)
  end
end

input = $stdin
stop = false
Signal.trap("TERM") { stop = true }
until stop
  t = now
  while (q = queue.first) && q[0] <= t
    queue.shift
    begin
      if q[2] == :ab
        rb.send(q[3], 0, "127.0.0.1", b_port) if b_port
      else
        ra.send(q[3], 0, "127.0.0.1", a_port)
      end
      counts[:sent] += 1
    rescue SystemCallError
      counts[:send_err] += 1
    end
  end
  wait = queue.empty? ? 0.2 : (queue.first[0] - now).clamp(0, 0.2)
  ready = IO.select([ra, rb, input].compact, nil, nil, wait)
  next unless ready

  ready[0].each do |s|
    if s.equal?(input)
      line = input.gets
      if line.nil?
        input = nil
        stop = true
      else
        command.(line)
      end
      next
    end
    loop do
      data, from = s.recvfrom_nonblock(65_536, exception: false)
      break if data == :wait_readable

      if s.equal?(rb)
        b_port = from[1] if b_port != from[1]
        handle.(:ba, data)
      else
        handle.(:ab, data)
      end
    rescue Errno::ECONNREFUSED
      next
    end
  end
end
log.("counts #{counts.sort.map { |k, v| "#{k}=#{v}" }.join(" ")}")
