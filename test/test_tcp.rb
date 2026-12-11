# frozen_string_literal: true

require_relative "helper"
require "digest"
require "openssl"
require "rbconfig"

class TestTCP < Minitest::Test
  include Helper

  def test_a_port_where_nothing_listens_refuses
    _, b = pair
    ["10.9.0.1", "fd09::1"].each do |host|
      e = assert_raises(Errno::ECONNREFUSED) { b.connect(host, 7) }
      assert_match(/ - #{host} port 7\z/, e.message)
    end
    e = assert_raises(Errno::ECONNREFUSED) { b.connect("::ffff:10.9.0.1", 7) }
    assert_match(/ - 10\.9\.0\.1 port 7\z/, e.message)
  end

  def test_an_address_that_no_peer_takes_is_unreachable
    _, b = pair
    assert_raises(Errno::ENETUNREACH) { b.connect("10.9.9.9", 7) }
    assert_raises(Errno::ENETUNREACH) { b.connect("fd09::9", 7) }
  end

  # No peer can be at a broadcast, a multicast, a loopback or an
  # unspecified address, or at an address of the tunnel, and a tunnel
  # drops what comes from one. So such an address is unreachable, even
  # through a peer whose AllowedIPs hold every address.
  def test_an_address_that_no_peer_can_have_is_unreachable
    _, b = pair(allowed_ips: ["0.0.0.0/0", "::/0"])
    ["255.255.255.255", "224.0.0.1", "127.0.0.1", "0.0.0.0", "10.9.0.2", "ff02::1", "::1", "::",
     "fd09::2"].each do |host|
      assert_raises(Errno::ENETUNREACH, host) { b.connect(host, 7, timeout: 0.5) }
    end
  end

  # a was not told where b is, so its SYN goes nowhere.
  def test_a_peer_that_does_not_answer_times_out
    a, = pair
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(Errno::ETIMEDOUT) { a.connect("10.9.0.2", 7, timeout: 0.2) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :>=, 0.2
  end

  def test_what_is_not_an_address_or_not_a_port
    a, = pair
    assert_raises(SocketError) { a.connect("example.com", 7) }
    assert_raises(SocketError) { a.connect("10.9.0.2/32", 7) }
    # The system would take each of these for an address that it does
    # not name: 8.9.0.2, 10.9.0.2, 0.0.0.1 and twice 0.0.0.0.
    ["010.9.0.2", "10.9.2", "1", "", nil].each do |host|
      assert_raises(SocketError) { a.connect(host, 7, timeout: 0.2) }
    end
    assert_raises(ArgumentError) { a.connect("10.9.0.2", 0) }
    assert_raises(ArgumentError) { a.connect("10.9.0.2", 65_536) }
    assert_raises(ArgumentError) { a.connect("10.9.0.2", "ssh") }
    assert_raises(ArgumentError) { a.connect("10.9.0.2", 22.5) }
    assert_equal 22, Sallyport::Tunnel.port("022")
  end

  # A zone names an interface of the system, such as the one that a
  # link-local IPv6 address is on. A tunnel has no interfaces, so connect
  # takes no address with a zone, whether or not the system has the
  # interface.
  def test_an_address_with_a_zone_raises_socket_error
    a, = pair
    ["fe80::2%lo", "fe80::2%nosuch", "fd09::2%lo", "::ffff:10.9.0.2%lo"].each do |host|
      e = assert_raises(SocketError) { a.connect(host, 7) }
      assert_equal "#{host.inspect} has a zone, and an address in a tunnel has none", e.message
    end
  end

  def test_closing_a_tunnel_ends_an_attempt
    a, = pair
    attempt = Thread.new { a.connect("10.9.0.2", 7) }
    attempt.report_on_exception = false
    sleep 0.01 until attempt.status == "sleep"
    a.close
    assert_raises(IOError) { attempt.value }
    assert_raises(IOError) { a.connect("10.9.0.2", 7) }
  end

  def test_a_listener_accepts_a_connection
    a, b = pair
    {"10.9.0.1" => "10.9.0.2", "fd09::1" => "fd09::2"}.each do |to, from|
      listener = a.listen(7)
      client = b.connect(to, 7)
      assert IO.select([listener], nil, nil, 5)
      server = listener.accept
      assert_instance_of Sallyport::Socket, server
      assert_equal [a, a, b], [listener, server, client].map(&:tunnel)
      assert_equal [to, 7], [client.remote_address.ip_address, client.remote_address.ip_port]
      assert_equal from, server.remote_address.ip_address
      assert_operator server.remote_address.ip_port, :>=, 49_152
      [client, server, listener].each(&:close)
    end
  end

  def test_accept_waits_no_longer_than_its_timeout
    a, = pair
    assert_nil a.listen(7).accept(timeout: 0.05)
  end

  def test_a_port_has_one_listener_at_a_time
    a, = pair
    listener = a.listen(7)
    assert_equal 7, listener.port
    e = assert_raises(Errno::EADDRINUSE) { a.listen(7) }
    assert_match(/ - TCP port 7\z/, e.message)
    listener.close
    assert listener.closed?
    a.listen(7)
    assert_raises(ArgumentError) { a.listen(0) }
  end

  def test_a_closed_listener_refuses
    a, b = pair
    a.listen(7).close
    assert_raises(Errno::ECONNREFUSED) { b.connect("10.9.0.1", 7) }
  end

  # The SYN of a connection over the backlog is dropped. It is sent again
  # a second later, and by then there is room.
  def test_a_connection_over_the_backlog_waits
    a, b = pair
    listener = a.listen(7, backlog: 1)
    b.connect("10.9.0.1", 7)
    waiting = Thread.new { b.connect("10.9.0.1", 7) }
    refute waiting.join(0.3)
    assert listener.accept(timeout: 5)
    assert waiting.value
    assert listener.accept(timeout: 5)
  end

  # The library takes the backlog as a C int, and holds it to the range
  # from 1 to 128. Tunnel#listen brings an Integer past the range of an
  # int to the end of that range on the same side, so every Integer is
  # taken.
  def test_a_listener_takes_any_backlog
    a, = pair
    [2**31 - 1, 2**31, 2**64, -2**31, -2**31 - 1, -2**64, 0, 129].each_with_index do |backlog, i|
      a.listen(7 + i, backlog: backlog).close
    end
    assert_equal [2**31 - 1, -2**31, 32], [2**64, -2**64, 32].map { |backlog| Sallyport::Tunnel.backlog(backlog) }
  end

  # A limit on descriptors holds for a whole process, so the accept runs
  # in a process of its own.
  def test_an_accept_with_no_descriptor_to_spare
    script = <<~'RUBY'
      require "sallyport"
      keys = Array.new(2) { Sallyport.private_key }
      a = Sallyport::Tunnel.new(private_key: keys[0], addresses: ["10.9.0.1"],
        peers: [{public_key: Sallyport.public_key(keys[1]), allowed_ips: ["10.9.0.2/32"]}])
      b = Sallyport::Tunnel.new(private_key: keys[1], addresses: ["10.9.0.2"],
        peers: [{public_key: Sallyport.public_key(keys[0]), endpoint: "127.0.0.1:#{a.listen_port}",
                 allowed_ips: ["10.9.0.1/32"]}])
      listener = a.listen(7)
      b.connect("10.9.0.1", 7)
      IO.select([listener], nil, nil, 5)
      Process.setrlimit(:NOFILE, Dir.children("/proc/self/fd").map(&:to_i).max + 1)
      held = []
      begin
        loop { held << File.open(File::NULL) }
      rescue Errno::EMFILE
        # Every descriptor that the limit allows is now in use.
      end
      begin
        listener.accept(timeout: 5)
        puts "accepted"
      rescue SystemCallError => e
        puts e.class
      end
    RUBY
    lib = File.expand_path("../lib", __dir__)
    assert_equal "Errno::EMFILE\n", IO.popen([RbConfig.ruby, "-I", lib, "-e", script], &:read)
  end

  def test_closing_a_listener_or_its_tunnel_ends_an_accept
    a, = pair
    [:first, :second].each do |round|
      listener = a.listen(7)
      waiting = Thread.new { listener.accept }
      waiting.report_on_exception = false
      sleep 0.01 until waiting.status == "sleep"
      (round == :first) ? listener.close : a.close
      assert_raises(IOError) { waiting.value }
    end
  end

  # The tunnel's thread may close its end of a listener's pair with an
  # answer of ours unread, and the system then reports a reset to our
  # end. This pair shows that without the race.
  def test_an_accept_takes_a_reset_for_the_close_of_the_tunnel
    a, = pair
    ours, theirs = UNIXSocket.pair(:SEQPACKET)
    listener = Sallyport::Listener.new(ours, 7, a)
    ours.send("\0", 0)
    theirs.close
    a.close
    assert_raises(IOError) { listener.accept(timeout: 1) }
  ensure
    ours&.close
  end

  # A question may be on its way to the tunnel's thread when another
  # thread closes the tunnel. Its answer is then that the tunnel was
  # closed, and never that the thread has failed.
  def test_a_question_that_a_close_overtakes_says_closed
    100.times do
      a, = pair
      asking = Thread.new do
        loop { a.connections }
      rescue IOError => e
        e
      end
      asking.report_on_exception = false
      sleep 0.001
      a.close
      assert_instance_of IOError, asking.value
    end
  end

  # A description that is longer than a socket pair holds is written as
  # its caller reads it. If the tunnel closes meanwhile, the caller is
  # told so, and is not given the part that was written.
  def test_a_description_that_a_close_cuts_short_is_not_returned
    a, b = pair(debug: "trace=100000")
    client, server = connection(a, b)
    transfer(client, server, Random.new(12).bytes(16 << 20))
    # The thread that asks is held where it would read the answer. The
    # tunnel's thread has the question by then, and can write no more of
    # the answer than the pair holds.
    held, closed = Queue.new, Queue.new
    asking = Thread.new do
      asker, once = Thread.current, true
      before_the_read = TracePoint.new(:c_call) do |call|
        next unless once && Thread.current == asker && call.method_id == :read

        once = false
        held << true
        closed.pop
      end
      before_the_read.enable { a.dump }
    rescue IOError => e
      e
    end
    asking.report_on_exception = false
    Timeout.timeout(10) { held.pop }
    a.close(linger: 0)
    closed << true
    answer = asking.value
    assert_instance_of IOError, answer, "the caller was given #{answer.to_s.bytesize} bytes"
    b.close(linger: 0)
  end

  def test_bytes_cross_each_way
    a, b = pair
    ["10.9.0.1", "fd09::1"].each do |to|
      client, server = connection(a, b, to: to)
      client.write("ping")
      assert_equal "ping", server.readpartial(16)
      server.write("pong")
      assert_equal "pong", client.readpartial(16)
    end
  end

  def test_a_tunnel_counts_its_connections
    a, b = pair
    assert_equal [0, 0], [a, b].map(&:connections)
    ends = connection(a, b)
    eventually { [a, b].map(&:connections) == [1, 1] }
    ends.each(&:close)
    eventually { [a, b].map(&:connections) == [0, 0] }
    # An attempt counts while it lasts. Nothing listens here for the SYN
    # to find, and the peer's answer ends the attempt.
    assert_raises(Errno::ECONNREFUSED) { b.connect("10.9.0.1", 8) }
    eventually { b.connections.zero? }
  end

  def test_a_tunnel_describes_itself
    a, b = pair
    connection(a, b)
    text = a.dump
    assert_match(/^\d+ datagrams in: 0 from no peer, 0 refused, 0 from a source not allowed, 0 to an address not the tunnel's$/, text)
    assert_match(/^#{Regexp.escape(a.peers.first.public_key)} 127\.0\.0\.1:#{b.listen_port} \d+ \d+ \d+$/, text)
    assert_match(/^open 10\.9\.0\.1:7 to 10\.9\.0\.2:\d+: ESTABLISHED, 0 bytes to send and 0 to give Ruby, /, text)
    refute_match(/^  Socket \{/, text)
    assert_equal Encoding::UTF_8, text.encoding
  end

  def test_a_trace_of_the_packets_inside_a_tunnel
    a, b = pair(debug: "trace=100")
    client, server = connection(a, b)
    client.write("ping")
    assert_equal "ping", server.readpartial(16)
    trace = b.dump[/^the last TCP packets.*\n((?: .*\n)+)/, 1].lines
    assert_match(/\A +\d+\.\d{4} out \d+>7 S seq \d+ ack 0 win \d+ len 0\n\z/, trace[0])
    assert_match(/\A +\d+\.\d{4} in  7>\d+ S\. seq \d+ ack \d+ win \d+ len 0\n\z/, trace[1])
    assert(trace.any? { |line| line.match?(/ out \d+>7 P?\. seq \d+ ack \d+ win \d+ len 4\n\z/) })
    # With a trace, the description has smoltcp's account of each socket
    # too.
    assert_match(/^  Socket \{ state: Established, /, b.dump)
    refute_match(/the last TCP packets/, pair.first.dump)
  end

  # A description can be longer than a socket pair holds. The tunnel's
  # thread then writes it as the caller reads it.
  def test_a_long_description_arrives_whole
    a, b = pair(debug: "trace=100000")
    client, server = connection(a, b)
    data = Random.new(12).bytes(8 << 20)
    assert_equal data.bytesize, transfer(client, server, data).bytesize
    text = a.dump
    assert_operator text.bytesize, :>, 300_000
    assert_match(/\A +\d+\.\d{4} (in |out) \d+>\d+ \S+ seq \d+ ack \d+ win \d+ len \d+\n\z/, text.lines.last)
  end

  # The setting has the thread panic when it is asked to describe the
  # tunnel, which a fault in the library might do at any time.
  def test_a_tunnel_whose_thread_has_failed
    a, b = pair(debug: "fail")
    _, server = connection(a, b)
    _, panic = capture_subprocess_io { assert_raises(Errno::ENETDOWN) { a.dump } }
    assert_match(/thread 'sallyport' .*panicked/, panic)
    assert_nil server.read(1)
    [-> { a.connect("10.9.0.2", 7) }, -> { a.listen(8) }, -> { a.peers }, -> { a.connections }, -> { a.dump }].each do |call|
      assert_raises(Errno::ENETDOWN, &call)
    end
    refute a.closed?
    a.close
    assert_raises(IOError) { a.peers }
    # a has told b nothing, and b would wait for it.
    b.close(linger: 0)
  end

  # Both tunnels take the setting. The one that receives the data drops
  # what arrives for 30 ms, part of the way through. The one that sends
  # it gets only the ACKs, which are too few to begin its outage.
  def test_a_transfer_gets_past_an_outage
    data = Random.new(3).bytes(6 << 20)
    client, server = connection(*pair(debug: "drop=1500:30"))
    writer = Thread.new { client.write(data) }
    got = +""
    got << server.readpartial(1 << 20) while got.bytesize < data.bytesize
    assert_equal Digest::SHA256.hexdigest(data), Digest::SHA256.hexdigest(got)
    writer.join
  end

  def test_a_socket_answers_for_its_tcp_connection
    client, server = connection(*pair)
    assert_equal ["AF_INET", 7, "10.9.0.1", "10.9.0.1"], client.peeraddr
    assert_equal "10.9.0.2", Addrinfo.new(server.getpeername).ip_address
    assert_equal 0, client.setsockopt(::Socket::IPPROTO_TCP, ::Socket::TCP_NODELAY, 1)
    assert_equal 0, client.setsockopt(::Socket::Option.bool(:INET, :TCP, :NODELAY, true))
    assert_equal 0, client.setsockopt(:SOCKET, :SNDBUF, 1 << 16)
    assert_equal 0, client.setsockopt(::Socket::Option.int(:UNIX, :SOCKET, :SNDBUF, 1 << 16))
    refute_respond_to client, :send_io
    assert_raises(NoMethodError) { Sallyport::Socket.pair }
    assert_raises(NoMethodError) { Sallyport::Socket.for_fd(client.fileno) }
    assert_match(/\A#<Sallyport::Socket 10\.9\.0\.1:7 fd=\d+>\z/, client.inspect)
  end

  # OpenSSL takes the descriptor and does its own reading and writing.
  def test_tls_runs_on_a_socket
    key = OpenSSL::PKey::EC.generate("prime256v1")
    name = OpenSSL::X509::Name.parse("/CN=10.9.0.1")
    cert = OpenSSL::X509::Certificate.new
    cert.version, cert.serial, cert.subject, cert.issuer, cert.public_key = 2, 1, name, name, key
    cert.not_before, cert.not_after = Time.now - 60, Time.now + 600
    cert.add_extension(OpenSSL::X509::ExtensionFactory.new(cert, cert).create_extension("subjectAltName", "IP:10.9.0.1"))
    cert.sign(key, "SHA256")
    client, server = connection(*pair)
    served = Thread.new do
      context = OpenSSL::SSL::SSLContext.new
      context.cert, context.key = cert, key
      tls = OpenSSL::SSL::SSLSocket.new(server, context).accept
      tls.write(tls.readpartial(64).upcase)
      tls.close
    end
    context = OpenSSL::SSL::SSLContext.new
    context.verify_mode = OpenSSL::SSL::VERIFY_PEER
    context.cert_store = OpenSSL::X509::Store.new.add_cert(cert)
    tls = OpenSSL::SSL::SSLSocket.new(client, context).connect
    tls.post_connection_check("10.9.0.1")
    assert_equal ["AF_INET", 7, "10.9.0.1", "10.9.0.1"], tls.peeraddr
    tls.write("over tls")
    assert_equal "OVER TLS", tls.read
    assert_match(/\ATLSv1\.[23]\z/, tls.ssl_version)
    served.join
  end

  def test_each_direction_ends_on_its_own
    client, server = connection(*pair)
    client.write("question")
    client.close_write
    assert_equal "question", server.read
    server.write("answer")
    server.close
    assert_equal "answer", client.read
  end

  def test_an_end_that_stops_reading_may_still_write
    client, server = connection(*pair)
    client.close_read
    server.write("unheard")
    client.write("still talking")
    assert_equal "still talking", server.readpartial(32)
    server.write("unheard as well")
    client.write(", and still")
    assert_equal ", and still", server.readpartial(32)
  end

  # The writer has more to send than the buffers along the way hold, so
  # it must wait for the reader, and the reader must get every byte.
  def test_a_reader_that_stops_holds_the_writer_and_loses_nothing
    data = Random.new(1).bytes(8 << 20)
    connection(*pair).permutation do |from, to|
      writer = Thread.new do
        from.write(data)
        :written
      end
      sleep 0.2
      assert writer.alive?
      got = +""
      got << to.readpartial(1 << 20) while got.bytesize < data.bytesize
      assert_equal Digest::SHA256.hexdigest(data), Digest::SHA256.hexdigest(got)
      assert_equal :written, writer.value
    end
  end

  def test_many_connections_at_once
    a, b = pair
    listener = a.listen(7, backlog: 32)
    servers = Thread.new do
      Array.new(24) do
        Thread.new(listener.accept(timeout: 10)) do |server|
          server.write(server.read.upcase)
          server.close
        end
      end.each(&:join)
    end
    clients = Array.new(24) do |i|
      Thread.new do
        client = b.connect("10.9.0.1", 7)
        client.write("stream #{i} " * 2000)
        client.close_write
        client.read.tap { client.close }
      end
    end
    clients.each_with_index { |client, i| assert_equal "STREAM #{i} " * 2000, client.value }
    servers.join
  end

  # A Unix socket has no way to tell of a reset, so the end of the stream
  # has to.
  def test_closing_with_bytes_unread_resets_the_connection
    client, server = connection(*pair)
    server.write("unread")
    assert client.wait_readable(5)
    client.close
    assert_nil server.read(1)
    # The tunnel's thread ends the stream and then closes its end. A
    # write may fall between the two, and the next one then finds that
    # what it wrote was never read.
    assert_raises(Errno::EPIPE, Errno::ECONNRESET) { loop { server.write("more") } }
  end

  def test_closing_a_tunnel_sends_what_was_written
    data = Random.new(2).bytes(1 << 20)
    [true, false].each do |closed|
      b, a = pair.reverse
      client, server = connection(a, b)
      reader = Thread.new { server.read }
      client.write(data)
      client.close if closed
      b.close
      assert_equal Digest::SHA256.hexdigest(data), Digest::SHA256.hexdigest(reader.value)
    end
  end

  def test_closing_a_tunnel_tells_its_peers
    [1, 0].each do |linger|
      a, b = pair
      client, server = connection(a, b)
      a.close(linger: linger)
      assert_nil server.read(1)
      assert client.wait_readable(5)
      assert_nil client.read(1)
    end
  end

  # The thread of a has failed, and acknowledges nothing. A close of b
  # with no linger resets the connection at SND.NXT and at SND.UNA, and
  # then serves on to answer a, for 50 ms at the least and 500 ms at the
  # most.
  def test_a_close_that_resets_what_was_not_acknowledged_serves_on
    a, b = pair(debug: "fail", debug_b: "trace=20")
    client, = connection(a, b)
    capture_subprocess_io { assert_raises(Errno::ENETDOWN) { a.dump } }
    client.write("never acknowledged")
    eventually { b.dump.include?("len 18") }
    begun = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    b.close(linger: 0)
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - begun
    assert_operator took, :>=, 0.05
    assert_operator took, :<, 1.5
    a.close
  end

  # A linger that is no number is refused before the tunnel is touched.
  def test_a_linger_that_is_no_number_leaves_the_tunnel_open
    a, = pair
    [nil, "soon", Float::NAN].each do |linger|
      assert_raises(TypeError, ArgumentError) { a.close(linger: linger) }
      refute_predicate a, :closed?
    end
    a.close(linger: Float::INFINITY)
    assert_predicate a, :closed?
  end
end
