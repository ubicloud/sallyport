# frozen_string_literal: true

# This prints rough numbers for SSH through a tunnel: how long a session
# takes to start, how long a command takes, and how fast a session
# carries bytes each way. The server is OpenSSH's sshd on the TCP of the
# Linux kernel, behind wireguard-go in a network namespace of its own,
# which bench/support/sshpeer makes. That takes root and /dev/net/tun.
#
#   ruby bench/ssh.rb [CLIENT] [PATH] [MIB]
#
# CLIENT is netssh, for Net::SSH, or native, for the SSH client in the
# library. PATH is tunnel, or loopback for the same sshd on 127.0.0.1
# without a tunnel, which says what the tunnel costs. MIB is the size of
# each transfer, 256 by default.
#
# The sshd is found on PATH, or in SSHD. OpenSSH from conda-forge is one:
#
#   mise use conda:openssh
#
# The sshpeer is built into tmp/bin with
#
#   go build -C bench/support/sshpeer -o ../../../tmp/bin/sshpeer .

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "sallyport"
require "tmpdir"
require "etc"

client_kind = ARGV.fetch(0, "netssh")
path = ARGV.fetch(1, "tunnel")
size = Integer(ARGV.fetch(2, "256")) << 20
$stdout.sync = true

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def cpu_seconds
  times = Process.times
  times.utime + times.stime
end

def which(name)
  ENV["PATH"].split(":").map { |dir| File.join(dir, name) }.find { |p| File.executable?(p) }
end

sshd = ENV["SSHD"] || which("sshd") or abort "there is no sshd: `mise use conda:openssh`, or set SSHD"
sshd = File.realpath(sshd)
keygen = File.join(File.dirname(sshd), "ssh-keygen")
peer = File.expand_path("../tmp/bin/sshpeer", __dir__)
abort "there is no #{peer}: see the top of this file" if path == "tunnel" && !File.executable?(peer)
begin
  Etc.getpwnam("sshd")
rescue ArgumentError
  abort "sshd wants a user named sshd for its privilege separation, and /var/empty"
end

dir = Dir.mktmpdir("sallyport-ssh")
at_exit { FileUtils.rm_rf(dir) }
%w[ed25519 ecdsa].each do |type|
  system(keygen, "-q", "-t", type, "-N", "", "-f", "#{dir}/host_#{type}", exception: true)
end
system(keygen, "-q", "-t", "ed25519", "-N", "", "-f", "#{dir}/id", exception: true)
File.write("#{dir}/authorized_keys", File.read("#{dir}/id.pub"))
File.chmod(0o600, "#{dir}/authorized_keys")
port = path == "tunnel" ? 22 : 2222
File.write("#{dir}/sshd_config", <<~CONFIG)
  Port #{port}
  #{"ListenAddress 127.0.0.1" if path == "loopback"}
  HostKey #{dir}/host_ed25519
  HostKey #{dir}/host_ecdsa
  AuthorizedKeysFile #{dir}/authorized_keys
  PermitRootLogin yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  StrictModes no
  PidFile none
  MaxStartups 100
  MaxSessions 100
CONFIG
sshd_command = [sshd, "-D", "-e", "-f", "#{dir}/sshd_config"]
log = File.open("#{dir}/log", "w")

tunnel = nil
if path == "tunnel"
  key, their_key = Sallyport.private_key, Sallyport.private_key
  tunnel = Sallyport::Tunnel.new(
    private_key: key, addresses: ["10.7.0.1", "fd07::1"],
    peers: [{public_key: Sallyport.public_key(their_key), allowed_ips: ["10.7.0.2/32", "fd07::2/128"]}]
  )
  said, says = IO.pipe
  pid = spawn(peer, their_key, Sallyport.public_key(key), "127.0.0.1:#{tunnel.listen_port}", *sshd_command,
              out: says, err: log)
  says.close
  ready = said.gets if said.wait_readable(10)
  abort "the sshpeer did not come up, and said:\n#{File.read(log.path)}" unless ready&.start_with?("ready")
  host = ready.end_with?("6\n") ? "fd07::2" : "10.7.0.2"
  sleep 0.01 until tunnel.peers.first.alive?
else
  pid = spawn(*sshd_command, err: log)
  host = "127.0.0.1"
  sleep 0.3
end
at_exit do
  Process.kill(:TERM, pid)
  Process.wait(pid)
end

# Each client answers the same four calls.
client =
  case client_kind
  when "netssh"
    require "net/ssh"
    Class.new do
      def initialize(host, port, key, tunnel)
        @args = [host, "root", {port: port, keys: [key], keys_only: true, proxy: tunnel || false, verify_host_key: :never,
                                non_interactive: true, use_agent: false}]
        # NETSSH_CIPHER, NETSSH_PACKET and NETSSH_WINDOW try other choices
        # of Net::SSH. The sizes are in KiB.
        @args[2][:encryption] = ENV["NETSSH_CIPHER"] if ENV["NETSSH_CIPHER"]
        @args[2][:max_pkt_size] = Integer(ENV["NETSSH_PACKET"]) << 10 if ENV["NETSSH_PACKET"]
        @args[2][:max_win_size] = Integer(ENV["NETSSH_WINDOW"]) << 10 if ENV["NETSSH_WINDOW"]
      end

      def start = Net::SSH.start(*@args[0, 2], **@args[2])
      def close(session) = session.close
      def exec(session, command) = session.exec!(command)

      def describe(session)
        a = session.transport.algorithms
        "#{a.kex} #{a.host_key} #{a.encryption_server} #{a.hmac_server}"
      end

      # Counts what a command writes, and keeps none of it.
      def download(session, command)
        got = 0
        channel = session.open_channel do |ch|
          ch.exec(command) { ch.on_data { |_, data| got += data.bytesize } }
        end
        channel.wait
        got
      end

      # Writes +size+ bytes to a command, no more than 2 MiB ahead of what
      # the session has sent.
      def upload(session, command, size)
        chunk = "x" * (1 << 16)
        left = size
        channel = session.open_channel { |ch| ch.exec(command) }
        session.loop do
          if left.positive? && channel.output.length < (2 << 20)
            n = [left, chunk.bytesize].min
            channel.send_data(n == chunk.bytesize ? chunk : chunk[0, n])
            left -= n
            channel.eof! if left.zero?
          end
          channel.active?
        end
        size
      end
    end.new(host, port, "#{dir}/id", tunnel)
  when "native"
    require "sallyport/ssh"
    Class.new do
      def initialize(host, port, key, tunnel)
        @host, @port, @key, @tunnel = host, port, File.read(key), tunnel
      end

      def start
        socket = @tunnel ? @tunnel.connect(@host, @port, timeout: 10) : TCPSocket.new(@host, @port)
        Sallyport::SSH.new(socket, "root", keys: [@key], verify: :never).tap { socket.close }.open(now + 10)
      end

      def close(session) = session.close
      def exec(session, command) = session.cmd(command)
      def describe(_session) = "russh's first choices"

      # Counts what a command writes, and keeps none of it: the messages
      # are read here, and not by Command#output, which keeps them.
      def download(session, command)
        io = session.exec(command).io
        got = 0
        while (message = io.recv(1 << 17)) && !message.empty?
          got += message.bytesize - 1 if message.start_with?("1")
        end
        io.close
        got
      end

      def upload(session, command, size)
        session.cmd(command, stdin: "x" * size)
        size
      end
    end.new(host, port, "#{dir}/id", tunnel)
  else
    abort "CLIENT is netssh or native"
  end

session = client.start
puts "#{client_kind} over #{path}, #{RUBY_DESCRIPTION}"
puts "algorithms  #{client.describe(session)}"
client.close(session)

def measure(count)
  Array.new(count) do
    start = now
    yield
    now - start
  end.sort
end

def report(name, times, what)
  puts format("%-11s %.2f ms at the median and %.2f ms at the 90th percentile, %s",
              name, times[times.size / 2] * 1e3, times[times.size * 9 / 10] * 1e3, what)
end

cpu = cpu_seconds
times = measure(30) { client.close(client.start) }
report("start", times, "to connect, exchange keys, authenticate and close")
puts format("            %.2f ms of CPU in this process for each", (cpu_seconds - cpu) / 30 * 1e3)

session = client.start
out = client.exec(session, "echo hello")
abort "exec said #{out.inspect}" unless out.to_s.strip == "hello"
cpu = cpu_seconds
times = measure(200) { client.exec(session, "true") }
report("exec", times, "for `true` on a channel of its own")
puts format("            %.2f ms of CPU in this process for each", (cpu_seconds - cpu) / 200 * 1e3)

cpu = cpu_seconds
start = now
got = client.download(session, "head -c #{size} /dev/zero")
took = now - start
abort "got #{got} bytes of #{size}" unless got == size
puts format("download    %.0f MiB/s, and %.0f%% of a CPU in this process, for %d MiB",
            size / took / (1 << 20), (cpu_seconds - cpu) / took * 100, size >> 20)

cpu = cpu_seconds
start = now
client.upload(session, "cat > /dev/null", size)
took = now - start
puts format("upload      %.0f MiB/s, and %.0f%% of a CPU in this process, for %d MiB",
            size / took / (1 << 20), (cpu_seconds - cpu) / took * 100, size >> 20)
client.close(session)

# Eight threads, each with a session of its own, as a program that
# reaches many hosts has.
threads = 8
sessions = Array.new(threads) { client.start }
cpu = cpu_seconds
start = now
sessions.map { |s| Thread.new { 50.times { client.exec(s, "true") } } }.each(&:join)
took = now - start
puts format("exec x%d    %.0f commands/s, and %.2f ms of CPU in this process for each",
            threads, threads * 50 / took, (cpu_seconds - cpu) / (threads * 50) * 1e3)
each = size / threads
cpu = cpu_seconds
start = now
sessions.map { |s| Thread.new { client.download(s, "head -c #{each} /dev/zero") } }.each(&:join)
took = now - start
puts format("download x%d %.0f MiB/s in all, and %.0f%% of a CPU in this process",
            threads, size / took / (1 << 20), (cpu_seconds - cpu) / took * 100)
sessions.each { |s| client.close(s) }
tunnel&.close(linger: 0)
