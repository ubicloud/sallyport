# frozen_string_literal: true

require_relative "helper"
require "ipaddr"
require "open3"
require "rbconfig"
require "tmpdir"

class TestTunnel < Minitest::Test
  include Helper

  # Returns what a tunnel says of a configuration that it refuses.
  def fault(...)
    assert_raises(ArgumentError) { Sallyport::Tunnel.new(...) }.message
  end

  def test_a_tunnel_holds_its_udp_port_until_it_is_closed
    key, = keypair
    parts = {private_key: key, addresses: ["10.9.0.1"], listen_port: free_udp_port}
    t = tunnel(**parts)
    refute t.closed?
    e = assert_raises(Errno::EADDRINUSE) { Sallyport::Tunnel.new(**parts) }
    assert_match(/ - UDP port #{parts[:listen_port]}\z/, e.message)
    t.close
    assert t.closed?
    tunnel(**parts)
    t.close
  end

  # The library reads the configuration while other threads run. Eight
  # megabytes of comments take it long enough for another thread to clear
  # the caller's String meanwhile. If the library read that String, the
  # test would end in a segmentation fault.
  def test_a_configuration_may_change_while_the_tunnel_is_made
    key, = keypair
    text = Sallyport::Tunnel.config(private_key: key, addresses: ["10.9.0.1"]) + ("# a line that says nothing\n" * 300_000)
    5.times do
      # A copy would share the memory of the String that it was made
      # from. This one has its own.
      conf = String.new(capacity: text.bytesize) << text
      wiper = Thread.new do
        sleep 0.001
        conf.clear
      end
      t = Sallyport::Tunnel.new(conf)
      wiper.join
      assert_operator t.listen_port, :>, 0
      t.close
    end
  end

  # What another thread raises in this one.
  class Raised < StandardError; end

  # Runs the block, and has another thread raise in this one at the end
  # of the first block in it that holds back interrupts. The exception
  # waits until that block ends, and is raised then, as one is that
  # another thread raises at the last check point in the block.
  def raised_as_a_mask_ends
    me, armed, kind = Thread.current, true, Thread.singleton_class
    kind.alias_method(:unwrapped_handle_interrupt, :handle_interrupt)
    kind.remove_method(:handle_interrupt)
    kind.define_method(:handle_interrupt) do |mask, &block|
      return unwrapped_handle_interrupt(mask, &block) unless armed && Thread.current == me

      armed = false
      unwrapped_handle_interrupt(mask) do
        given = block.call
        # Thread#raise returns once the exception is queued.
        Thread.new { me.raise(Raised, "from another thread") }.join
        given
      end
    end
    assert_raises(Raised) { yield }
  ensure
    kind.remove_method(:handle_interrupt)
    kind.alias_method(:handle_interrupt, :unwrapped_handle_interrupt)
    kind.remove_method(:unwrapped_handle_interrupt)
  end

  # Returns the IOs that would close their descriptors if the collector
  # took them.
  def owners
    ObjectSpace.each_object(IO).select do |io|
      !io.closed? && io.autoclose?
    rescue IOError
      # An IO that was made and never opened has no descriptor.
      false
    end
  end

  # Each call that makes a descriptor or a tunnel holds back an exception
  # of another thread until what it made is held where an ensure closes
  # it. An exception that comes as the masked block ends is raised then,
  # and what the call made is closed at once, with no wait for the
  # collector.
  def test_an_exception_at_the_end_of_a_call_closes_what_the_call_made
    a, b = pair
    listener = a.listen(9)
    client = b.connect("10.9.0.1", 9)
    @closers << -> { [client, listener].each(&:close) }
    assert IO.select([listener], nil, nil, 5)
    # The collector would close what a call left, and the test would not
    # see it.
    GC.disable
    calls = {listen: -> { a.listen(7) }, accept: -> { listener.accept }, ask: -> { a.connections },
             connect: -> { b.connect("10.9.0.1", 9) }}
    calls.each do |call, made|
      before = owners
      raised_as_a_mask_ends(&made)
      assert_empty owners - before, call
    end
    a.listen(7).close
    # Tunnel.new is allocate and initialize. The test keeps what allocate
    # gave, which a caller would not have.
    key, = keypair
    parts = {private_key: key, addresses: ["10.9.0.3"], listen_port: free_udp_port}
    t = Sallyport::Tunnel.allocate
    raised_as_a_mask_ends { t.send(:initialize, **parts) }
    assert t.closed?
    tunnel(**parts)
  ensure
    GC.enable
  end

  # Runs the block, and has another thread raise in this one as +tunnel+
  # reads how a call fared. connect and listen read that after their
  # masked block has ended, and before they hand on what they made.
  def raised_as_a_call_fares(tunnel)
    me = Thread.current
    tunnel.singleton_class.define_method(:outcome) do |*args|
      # Nothing holds the exception back here, so it is raised at once.
      Thread.new { me.raise(Raised, "from another thread") }.join
      super(*args)
    end
    assert_raises(Raised) { yield }
  ensure
    tunnel.singleton_class.remove_method(:outcome)
  end

  # connect and listen raise an exception that comes after their masked
  # block, before they hand on what they made, at once. The ensure around
  # the block then closes what the call made.
  def test_an_exception_after_the_mask_of_a_call_closes_what_the_call_made
    a, b = pair
    listener = a.listen(9)
    @closers << -> { listener.close }
    GC.disable
    calls = {listen: [a, -> { a.listen(7) }], connect: [b, -> { b.connect("10.9.0.1", 9) }]}
    calls.each do |call, (t, made)|
      before = owners
      raised_as_a_call_fares(t, &made)
      assert_empty owners - before, call
    end
    a.listen(7).close
  ensure
    GC.enable
  end

  # The system gives a signal of the process to a thread that has not
  # blocked it. The tunnel's thread has blocked every signal that can be
  # blocked, so no handler of the program runs on it.
  def test_the_thread_of_a_tunnel_takes_no_signal
    key, = keypair
    tunnel(private_key: key, addresses: ["10.9.0.1"])
    # The thread has every signal blocked from its first instruction,
    # because it takes the mask of the thread that made it. It has its
    # name only once it has run, which may be after the tunnel is made.
    status = eventually do
      Dir["/proc/self/task/*/status"].map { |path| File.read(path) }.find { |text| text.start_with?("Name:\tsallyport\n") }
    end
    blocked = status[/^SigBlk:\t(\h+)$/, 1].to_i(16)
    %w[INT TERM HUP USR1 USR2 CHLD ALRM VTALRM PROF PIPE].each do |name|
      assert_equal 1, blocked[Signal.list.fetch(name) - 1], "SIG#{name}"
    end
  end

  def test_a_tunnel_tells_its_port
    key, = keypair
    port = free_udp_port
    assert_equal port, tunnel(private_key: key, addresses: ["10.9.0.1"], listen_port: port).listen_port
    assert_operator tunnel(private_key: key, addresses: ["10.9.0.1"]).listen_port, :>, 0
  end

  def test_a_peer_before_its_handshake
    key, = keypair
    _, first = keypair
    _, second = keypair
    peers = [{public_key: first, endpoint: "127.0.0.1:9", allowed_ips: ["10.9.0.2/32"]}, {public_key: second}]
    t = tunnel(private_key: key, addresses: ["10.9.0.1"], peers: peers)
    assert_equal [[first, "127.0.0.1:9", nil, 0, 0], [second, nil, nil, 0, 0]], t.peers.map(&:to_a)
    assert_equal [Encoding::UTF_8] * 2, t.peers.first.first(2).map(&:encoding)
    refute t.peers.first.alive?
    t.close
    assert_raises(IOError) { t.peers }
  end

  # The tunnel's thread answers with nothing for a tunnel that has no
  # peer, and that is not the silence of a thread that has failed.
  def test_a_tunnel_with_no_peer
    key, = keypair
    t = tunnel(private_key: key, addresses: ["10.9.0.1"])
    assert_empty t.peers
    assert_equal 0, t.connections
  end

  # b's keepalive has it shake hands with a at once. a was not told where
  # b is, and learns it from the handshake.
  def test_two_tunnels_shake_hands
    (a_key, a_public), (b_key, b_public) = keypair, keypair
    a = tunnel(private_key: a_key, addresses: ["10.9.0.1"], peers: [{public_key: b_public, allowed_ips: ["10.9.0.2/32"]}])
    # b is not there yet, so its handshake cannot have come.
    assert_nil a.peers.first.endpoint
    a_is = {public_key: a_public, allowed_ips: ["10.9.0.1/32"], endpoint: "127.0.0.1:#{a.listen_port}"}
    b = tunnel(private_key: b_key, addresses: ["10.9.0.2"], peers: [a_is.merge(persistent_keepalive: 25)])
    eventually { a.peers.first.alive? && b.peers.first.alive? }
    assert_equal "127.0.0.1:#{b.listen_port}", a.peers.first.endpoint
    assert_operator b.peers.first.handshake_age, :<, 10
  end

  # Says whether a UDP socket can be bound to the loopback address of
  # IPv6. A tunnel's UDP socket is an IPv6 one only where the system has
  # IPv6, and the test of a peer there needs the address.
  def ipv6_loopback?
    socket = UDPSocket.new(Socket::AF_INET6)
    socket.bind("::1", 0)
    true
  rescue SystemCallError
    false
  ensure
    socket&.close
  end

  # As above, with b told that a is at an IPv6 address. The handshake
  # tells a where b is, and a connection crosses.
  def test_two_tunnels_shake_hands_over_ipv6
    skip "the host has no IPv6 on its loopback" unless ipv6_loopback?
    (a_key, a_public), (b_key, b_public) = keypair, keypair
    a = tunnel(private_key: a_key, addresses: ["10.9.0.1"], peers: [{public_key: b_public, allowed_ips: ["10.9.0.2/32"]}])
    a_is = {public_key: a_public, allowed_ips: ["10.9.0.1/32"], endpoint: "[::1]:#{a.listen_port}"}
    b = tunnel(private_key: b_key, addresses: ["10.9.0.2"], peers: [a_is.merge(persistent_keepalive: 25)])
    eventually { a.peers.first.alive? && b.peers.first.alive? }
    assert_equal "[::1]:#{b.listen_port}", a.peers.first.endpoint
    client, server = connection(a, b)
    assert_equal "over IPv6", transfer(client, server, "over IPv6")
  end

  def test_a_configuration_for_wg_quick
    key, = keypair
    _, peer = keypair
    tunnel(<<~CONF)
      [Interface]
      PrivateKey = #{key}
      Address = 10.9.0.1/24, fd09::1/64  # a comment
      MTU = 1280
      DNS = 10.9.0.53

      [Peer]
      PublicKey = #{peer}
      Endpoint = localhost:51820
      AllowedIPs = 10.9.0.0/24, fd09::/64
      PersistentKeepalive = 25
    CONF
  end

  def test_a_fault_in_the_configuration
    key, = keypair
    text = "[Interface]\nPrivateKey = #{key}\nAddress = 10.9.0.1\nColour = red"
    assert_equal "line 4: unknown key colour", fault(text)
    assert_equal "line 2: a key must be 32 bytes in base64", fault(private_key: "short", addresses: ["10.9.0.1"])
    assert_equal "a tunnel has from 1 to 8 addresses", fault(private_key: key, addresses: [])
    peer = {public_key: key, allowed_ips: ["10.9.0.2/32"]}
    parts = {private_key: key, addresses: ["10.9.0.1"], peers: [peer, peer]}
    assert_equal "two peers have the same PublicKey", fault(**parts)
    assert_match(/line break/, fault(private_key: key, addresses: ["10.9.0.1\nMTU = 1"]))
    assert_match(/NUL/, fault("#{text}\0"))
    assert_raises(TypeError) { Sallyport::Tunnel.new(51_820) }
    assert_equal 'bad debug knob "loud"', fault(text.sub(/\nColour.*/, ""), debug: "trace=5,loud")
    assert_raises(TypeError) { Sallyport::Tunnel.new(text, debug: 5) }
    assert_raises(ArgumentError) { Sallyport::Tunnel.new(text, private_key: key, addresses: ["10.9.0.1"]) }
  end

  # Tunnel.new checks the configuration and the debug text with the same
  # code, and the library has one reason for either C string that is not
  # UTF-8. So each names the configuration for a fault in the debug text.
  # This is the fault: the configuration here is good.
  def test_a_fault_in_the_debug_text_is_named_for_the_configuration
    key, = keypair
    text = "[Interface]\nPrivateKey = #{key}\nAddress = 10.9.0.1"
    tunnel(text, debug: "trace=5")
    e = assert_raises(TypeError) { Sallyport::Tunnel.new(text, debug: 5) }
    assert_equal "the configuration is not a String", e.message
    assert_equal "the configuration holds a NUL", fault(text, debug: "trace=5\0")
    assert_equal "the configuration is not UTF-8", fault(text, debug: "trace=\xff".b)
  end

  # Runs Ruby on +script+ in a process whose resolver asks a name server
  # that is not there, and returns what the process printed. Returns nil
  # where the system does not let a process put files of its own in
  # place of /etc/resolv.conf and /etc/nsswitch.conf.
  def with_a_resolver_that_fails(script)
    Dir.mktmpdir do |dir|
      File.write("#{dir}/resolv.conf", "nameserver 127.0.0.9\noptions timeout:1 attempts:1\n")
      File.write("#{dir}/nsswitch.conf", "hosts: files dns\n")
      files = ["#{dir}/resolv.conf", "#{dir}/nsswitch.conf"]
      binds = 'mount --bind "$1" /etc/resolv.conf && mount --bind "$2" /etc/nsswitch.conf'
      return nil unless system("unshare", "-rm", "sh", "-c", binds, "sh", *files, out: File::NULL, err: File::NULL)

      lib = File.expand_path("../lib", __dir__)
      Open3.capture2e("unshare", "-rm", "sh", "-c", "#{binds} && exec \"$3\" -w -I\"$4\" -e \"$5\"", "sh", *files,
                      RbConfig.ruby, lib, script).first
    end
  end

  # The resolver reads /etc/hosts, and asks a name server that does not
  # answer for any other name. getaddrinfo(3) then fails with EAI_AGAIN,
  # which says that the failure is temporary, and Addrinfo.getaddrinfo
  # raises SocketError with that code. Ruby gives the code from 3.3 on.
  # The library gives Tunnel.new the same code, and Tunnel.new raises
  # SocketError too, so the caller can tell that the same configuration
  # may give a tunnel later.
  def test_a_name_that_the_resolver_cannot_look_up_for_now_raises_socket_error
    script = <<~RUBY
      require "sallyport"
      require "socket"
      key = Sallyport.private_key
      ["localhost", "peer.example.net"].each do |host|
        peer = {public_key: Sallyport.public_key(key), endpoint: "\#{host}:51820"}
        Sallyport::Tunnel.new(private_key: key, addresses: ["10.9.0.1"], peers: [peer]).close
        puts "\#{host}: a tunnel"
      rescue => e
        puts "\#{host}: \#{e.class}: \#{e.message}"
      end
      begin
        Addrinfo.getaddrinfo("peer.example.net", 51820, nil, :DGRAM)
      rescue SocketError => e
        puts "Addrinfo: \#{e.respond_to?(:error_code) ? e.error_code : "no code"}"
      end
    RUBY
    out = with_a_resolver_that_fails(script)
    skip "the system lets no process have a resolv.conf of its own" unless out
    code = defined?(Socket::ResolutionError) ? Socket::EAI_AGAIN : "no code"
    assert_equal <<~OUT, out
      localhost: a tunnel
      peer.example.net: SocketError: line 6: endpoint has a name that did not resolve, and the failure was temporary
      Addrinfo: #{code}
    OUT
  end

  # Some systems let no process have a resolv.conf of its own. There a
  # stand-in for the library fails as the library does in the test above.
  def test_a_failure_of_the_resolver_for_now_raises_socket_error
    reason = "line 6: endpoint has a name that did not resolve, and the failure was temporary"
    library = Module.new
    library.const_set(:OPEN, lambda do |_, _, buffer, _|
      buffer[0, reason.bytesize + 1] = "#{reason}\0"
      Fiddle.last_error = Socket::EAI_AGAIN
      Fiddle::NULL
    end)
    Sallyport::Tunnel.const_set(:Native, library)
    assert_equal reason, assert_raises(SocketError) { Sallyport::Tunnel.new("") }.message
  ensure
    Sallyport::Tunnel.send(:remove_const, :Native) if Sallyport::Tunnel.const_defined?(:Native, false)
  end

  def test_the_parts_of_a_configuration
    key, = keypair
    parts = {private_key: key, addresses: [IPAddr.new("10.9.0.1")], listen_port: 51_820, mtu: 1280}
    peer = {public_key: key, endpoint: "192.0.2.1:51820", allowed_ips: [IPAddr.new("10.9.0.0/24"), "fd09::/64"]}
    assert_equal <<~CONF.chomp, Sallyport::Tunnel.config(**parts, peers: [peer.merge(persistent_keepalive: 25)])
      [Interface]
      PrivateKey = #{key}
      Address = 10.9.0.1/32
      ListenPort = 51820
      MTU = 1280
      [Peer]
      PublicKey = #{key}
      Endpoint = 192.0.2.1:51820
      AllowedIPs = 10.9.0.0/24, fd09::/64
      PersistentKeepalive = 25
    CONF
    ["10.9.0.2/32, 0.0.0.0/0", "10.9.0.2/32 # and no more"].each do |allowed|
      assert_raises(ArgumentError) { Sallyport::Tunnel.config(**parts, peers: [peer.merge(allowed_ips: [allowed])]) }
    end
  end

  def test_a_tunnel_has_one_owner
    key, = keypair
    t = tunnel(private_key: key, addresses: ["10.9.0.1"])
    assert_raises(TypeError) { t.dup }
    assert_raises(TypeError) { t.clone }
    # A copy that had the finalizer would close the tunnel here.
    GC.start
    refute t.closed?
    t.close
    t.close
    assert t.closed?
  end
end
