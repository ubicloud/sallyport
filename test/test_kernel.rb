# frozen_string_literal: true

require_relative "helper"
require "digest"
require "tempfile"

# These tests have a third TCP at the other end, that of the Linux kernel,
# which is what an sshd behind a tunnel has. The fixture is wireguard-go on
# a TUN device in a network namespace of its own, with a forwarder on
# kernel sockets. It makes the ring that Wireproxy makes: its port 7000
# leads back to port 7001 here.
#
# A namespace and a TUN device take privilege, so the tests are skipped
# where there is none.
class TestKernel < Minitest::Test
  include Helper

  KERNELPEER = Helper.fixture("kernelpeer")

  def setup
    super
    skip "there is no kernelpeer: run `rake fixtures`" unless KERNELPEER
    skip "the kernel's ring takes root and /dev/net/tun" unless Process.uid.zero? && File.exist?("/dev/net/tun")
  end

  # Starts a tunnel and the fixture, and makes a connection round the
  # ring. Returns the tunnel, the end that connected, the end that
  # accepted, the fixture's address in the family that the kernel has,
  # and the listener. +sysctl+ names the sysctls that the fixture sets in
  # its namespace.
  def around(debug: nil, sysctl: "")
    (key, public), (their_key, their_public) = keypair, keypair
    peer = {public_key: their_public, allowed_ips: ["10.7.0.2/32", "fd07::2/128"]}
    t = tunnel(private_key: key, addresses: ["10.7.0.1", "fd07::1"], peers: [peer], debug: debug)
    # A tunnel started again has the key and the port of this one.
    @again = -> { tunnel(private_key: key, addresses: ["10.7.0.1", "fd07::1"], peers: [peer], listen_port: t.listen_port) }
    listener = t.listen(7001)
    log = Tempfile.new(["kernelpeer", ".log"])
    @closers << -> { log.close! }
    said, says = IO.pipe
    @fixture = spawn_fixture("env", "KERNELPEER_SYSCTL=#{sysctl}", KERNELPEER, their_key, public,
                             "127.0.0.1:#{t.listen_port}", out: says, err: log.path)
    says.close
    ready = said.gets if said.wait_readable(10)
    flunk "the fixture did not come up, and said:\n#{File.read(log.path)}" unless ready&.start_with?("ready")
    theirs = ready.end_with?("6\n") ? "fd07::2" : "10.7.0.2"
    eventually { t.peers.first.alive? }
    client = t.connect(theirs, 7000, timeout: 5)
    server = listener.accept(timeout: 5)
    assert_equal theirs, server.remote_address.ip_address
    @closers << -> { [client, server, listener].each(&:close) }
    [t, client, server, theirs, listener]
  end

  # Ends a connection round the ring with the kernel's end of it closing
  # first. The kernel then holds the connection in TIME-WAIT for a
  # minute.
  def end_from_the_kernel(t, client, server)
    server.close
    assert_equal "", client.read
    client.close
    eventually { t.connections.zero? }
  end

  # Runs a command in the fixture's network namespace, and returns what
  # it printed. The fixture is the child of the shell that holds it, and
  # one of its threads made the namespace and is in it.
  def inside(*command)
    mine = File.readlink("/proc/self/ns/net")
    child = Dir.glob("/proc/[0-9]*/status").find do |path|
      File.read(path)[/^PPid:\s+(\d+)$/, 1] == @fixture.to_s
    rescue SystemCallError
      false
    end
    net = child && Dir.glob(File.join(File.dirname(child), "task/[0-9]*/ns/net")).find do |path|
      File.readlink(path) != mine
    end
    flunk "the fixture has no namespace of its own" unless net
    out = IO.popen(["nsenter", "--net=#{net}", *command], err: [:child, :out], &:read)
    flunk "#{command.join(" ")} failed:\n#{out}" unless $?.success?
    out
  end

  # Returns the kernel's sockets of port 7000 that are not listening.
  def kernel_sockets
    inside("ss", "-Htn", "( sport = :7000 )").lines
  end

  def test_bytes_go_round_the_ring
    _, client, server = around
    client.write("ping")
    assert_equal "ping", server.readpartial(16)
    server.write("pong")
    assert_equal "pong", client.readpartial(16)
  end

  # The kernel passes on the end of one direction, as Wireproxy does not.
  def test_each_direction_ends_on_its_own
    t, client, server = around
    client.write("question")
    client.close_write
    assert_equal "question", server.read
    server.write("answer")
    server.close
    assert_equal "answer", client.read
    client.close
    eventually { t.connections.zero? }
  end

  def test_a_large_transfer_each_way_at_once
    _, client, server = around
    up, down = Random.new(8).bytes(6 << 20), Random.new(9).bytes(6 << 20)
    back = Thread.new { transfer(server, client, down) }
    assert_equal Digest::SHA256.hexdigest(up), Digest::SHA256.hexdigest(transfer(client, server, up))
    assert_equal Digest::SHA256.hexdigest(down), Digest::SHA256.hexdigest(back.value)
  end

  def test_a_port_where_the_kernel_does_not_listen_refuses
    t, _, _, theirs = around
    assert_raises(Errno::ECONNREFUSED) { t.connect(theirs, 9, timeout: 5) }
  end

  # The kernel lets a connection from the tunnel take a port that is in
  # TIME-WAIT only if its SYN is numbered beyond what the old connection
  # sent. Otherwise the kernel answers with an ACK, and the reset that
  # answers the ACK does not end the TIME-WAIT where tcp_rfc1337 is set.
  # The SYN is sent again after a second, with the same number. With one
  # local port, each connection after the first meets a TIME-WAIT. The
  # tunnel's clock goes on by more between two connections than the few
  # numbers that each uses, so none waits.
  def test_a_connection_to_a_port_in_time_wait_is_made_at_once
    t, client, server, theirs, listener = around(debug: "ports=1", sysctl: "net.ipv4.tcp_rfc1337=1")
    20.times do
      end_from_the_kernel(t, client, server)
      client = t.connect(theirs, 7000, timeout: 0.5)
      server = listener.accept(timeout: 5)
    end
    end_from_the_kernel(t, client, server)
  end

  # A tunnel that closes with a connection open sends the last packet,
  # its ACK of the kernel's FIN. The tunnel is started again, with the
  # same key and port. It has no session, and no endpoint for the
  # fixture, which it had only heard from. The fixture keeps its session.
  # wireguard-go begins a handshake when data that it sent has had no
  # answer for 15 seconds, and a keepalive is not data. But it sends a
  # keepalive ten seconds after the last data that it read, and the new
  # tunnel answers that with an initiation.
  def test_a_tunnel_started_again_is_heard_once_the_peer_sends
    t, _, _, theirs = around
    t.close
    again = @again.call
    began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    answered = nil
    until answered || Process.clock_gettime(Process::CLOCK_MONOTONIC) > began + 16
      begin
        again.connect(theirs, 9, timeout: 1)
      rescue Errno::ECONNREFUSED
        answered = Process.clock_gettime(Process::CLOCK_MONOTONIC) - began
      rescue Errno::ETIMEDOUT
        nil
      end
    end
    assert answered, "no connect is answered"
    assert_operator answered, :<, 13, "the keepalive comes ten seconds after the close"
    assert again.peers.first.alive?
  end

  def test_a_transfer_from_the_kernel_gets_past_an_outage
    _, client, server = around(debug: "drop=1500:30")
    data = Random.new(10).bytes(6 << 20)
    assert_equal Digest::SHA256.hexdigest(data), Digest::SHA256.hexdigest(transfer(server, client, data))
  end

  # The kernel loses the last bytes that the tunnel sends it: a rule of
  # the namespace's firewall drops each segment to port 7000 that is no
  # reset. The tunnel then closes. The kernel takes a reset only at the
  # number that it expects next (RFC 5961), which is where those bytes
  # begin, and not at SND.NXT, which is past them. The close also resets
  # the connection at SND.UNA, which is that number, so the kernel ends
  # its end of the connection.
  def test_the_kernel_ends_a_connection_whose_tail_it_lost_at_a_close
    t, client, server, theirs = around
    client.write("seen")
    assert_equal "seen", server.readpartial(16)
    tables = theirs.include?(":") ? "ip6tables" : "iptables"
    inside(tables, "-I", "INPUT", "-p", "tcp", "--dport", "7000", "--tcp-flags", "RST", "NONE", "-j", "DROP")
    client.write("lost")
    eventually { inside(tables, "-nvxL", "INPUT", "1").split.first.to_i.positive? }
    t.close(linger: 0)
    eventually(within: 1) { kernel_sockets.empty? }
  end

  # The kernel takes some bytes, and its ACK of them is lost: a rule of
  # its firewall drops each segment from port 7000 that is no reset. Then
  # it loses the bytes after them, as the test above has it. The number
  # that it expects next is between SND.UNA and SND.NXT, and it takes
  # neither reset of the close. It answers each with a challenge ACK, and
  # once the rule is gone the ACK reaches the tunnel. The close serves on
  # after its resets, and answers the ACK with a reset at the number that
  # it acknowledges, which the kernel takes.
  def test_the_kernel_ends_a_connection_whose_ack_it_lost_at_a_close
    t, client, server, theirs = around
    tables = theirs.include?(":") ? "ip6tables" : "iptables"
    inside(tables, "-I", "OUTPUT", "-p", "tcp", "--sport", "7000", "--tcp-flags", "RST", "NONE", "-j", "DROP")
    client.write("taken")
    assert_equal "taken", server.readpartial(16)
    eventually { inside(tables, "-nvxL", "OUTPUT", "1").split.first.to_i.positive? }
    inside(tables, "-I", "INPUT", "-p", "tcp", "--dport", "7000", "--tcp-flags", "RST", "NONE", "-j", "DROP")
    client.write("lost")
    eventually { inside(tables, "-nvxL", "INPUT", "1").split.first.to_i.positive? }
    inside(tables, "-D", "OUTPUT", "1")
    t.close(linger: 0)
    eventually(within: 1) { kernel_sockets.empty? }
  end
end
