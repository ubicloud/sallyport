# frozen_string_literal: true

require_relative "helper"
require "tmpdir"

# The tests of the SSH client in ext/sallyport/src/ssh.rs. Each holds it to a
# care that Ubicloud's Sshable and monitor take with Net::SSH, which
# bench/ssh.md lists. The server is bench/support/lightsshd, on the
# loopback interface, or OpenSSH's sshd where only it will do.
#
# They are skipped unless the client is built, lightsshd is built into
# tmp/bin, and ssh-keygen is on PATH:
#
#   rake compile   # builds the library with the feature "ssh"
#   go build -C bench/support/lightsshd -o ../../../tmp/bin/lightsshd .
class TestSSH < Minitest::Test
  include Helper

  LIGHTSSHD = Helper.fixture("lightsshd")
  BUILT = begin
    !!Sallyport::Native::LIB["sps_open_tunnel"]
  rescue Fiddle::DLError
    false
  end
  KEYGEN = ENV["PATH"].split(":").map { |d| File.join(d, "ssh-keygen") }.find { |p| File.executable?(p) }

  require "sallyport/ssh" if BUILT
  SSH = Sallyport::SSH if BUILT

  def setup
    super
    skip "the client is not built" unless BUILT
    skip "there is no lightsshd: see the top of this file" unless LIGHTSSHD
    skip "there is no ssh-keygen" unless KEYGEN
    @dir = Dir.mktmpdir("sallyport-ssh-test")
    @closers << -> { FileUtils.rm_rf(@dir) }
  end

  def now = SSH.now

  # Returns the private key, in the format of OpenSSH, and the public key
  # of a new key pair.
  def ssh_keypair(name = "id")
    system(KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", "#{@dir}/#{name}", exception: true)
    [File.read("#{@dir}/#{name}"), File.read("#{@dir}/#{name}.pub")]
  end

  # Starts lightsshd for the public key, and returns its port, its host
  # key, and its pid.
  def lightsshd(public_key, spawn: method(:spawn_fixture))
    File.write("#{@dir}/authorized", public_key)
    port = free_tcp_port
    pid = spawn.call(LIGHTSSHD, "127.0.0.1:#{port}", "#{@dir}/authorized", "#{@dir}/hostkey.pub")
    eventually { File.size?("#{@dir}/hostkey.pub") && (TCPSocket.new("127.0.0.1", port).close || true) rescue false }
    [port, File.read("#{@dir}/hostkey.pub").split.first(2).join(" "), pid]
  end

  def session(port, key, **options)
    socket = TCPSocket.new("127.0.0.1", port)
    ssh = SSH.new(socket, "anyone", keys: Array(key), **options)
    socket.close
    @closers << -> { ssh.close }
    ssh
  end

  def server
    @server ||= begin
      key, public_key = ssh_keypair
      port, host_key, = lightsshd(public_key)
      [port, key, host_key]
    end
  end

  # Sshable#cmd returns the standard output of a command that exits
  # with 0.
  def test_a_command_gives_its_output
    port, key = server
    ssh = session(port, key).open
    assert_equal "hello\n", ssh.cmd("echo hello")
  end

  # Sshable#cmd keeps standard error apart, and raises SshError with the
  # exit code.
  def test_a_command_that_fails_raises_with_its_code_and_both_outputs
    port, key = server
    ssh = session(port, key)
    e = assert_raises(SSH::CommandError) { ssh.cmd("echo-err oops") }
    assert_equal 3, e.exit_code
    assert_equal "oops\n", e.stderr
    assert_equal "", e.stdout
    assert_equal "command exited with an error: echo-err oops", e.message
  end

  # Sshable#cmd raises SshTimeout, with the signal, when a signal ends
  # the command.
  def test_a_signal_raises_a_timeout_that_names_it
    port, key = server
    e = assert_raises(SSH::CommandTimeout) { session(port, key).cmd("kill") }
    assert_equal "KILL", e.exit_signal
    assert_nil e.exit_code
    assert_match(/killed by signal KILL/, e.message)
  end

  # Sshable#cmd loops on the channel until a deadline, closes the channel
  # there, and raises SshTimeout. The session goes on.
  def test_a_deadline_ends_a_command_and_leaves_the_session
    port, key = server
    ssh = session(port, key).open
    start = now
    e = assert_raises(SSH::CommandTimeout) { ssh.cmd("sleep 30", timeout: 0.3) }
    assert_in_delta 0.3, now - start, 0.2
    assert_match(/timed out/, e.message)
    assert ssh.live?
    assert_equal "again\n", ssh.cmd("echo again")
  end

  # Sshable#cmd sends stdin and then its end.
  def test_input_goes_to_a_command_and_ends
    port, key = server
    data = Random.new(1).bytes(3 << 20)
    assert_equal data, session(port, key).cmd("cat", stdin: data).b
  end

  # An exception from another thread, as the dispatcher's apoptosis and
  # Timeout raise, leaves no channel open.
  def test_a_thread_that_is_killed_closes_its_command
    port, key = server
    ssh = session(port, key).open
    tasks = SSH.tasks
    thread = Thread.new { ssh.cmd("sleep 30") }
    eventually { SSH.tasks > tasks }
    thread.kill.join
    eventually { SSH.tasks == tasks }
    assert_equal "after\n", ssh.cmd("echo after")
  end

  # Net::SSH's verify_host_key: :accept_new takes a key when none is
  # known, and Sshable stores it, as KnownHosts#add is told of it.
  def test_a_new_host_key_is_taken_and_told
    port, key, host_key = server
    ssh = session(port, key, verify: :accept_new).open
    assert ssh.new_host_key
    assert_equal host_key, ssh.host_key
    again = session(port, key, verify: :always, known_hosts: [host_key]).open
    refute again.new_host_key
  end

  # Sshable uses verify_host_key: :always when it knows keys, and
  # :accept_new refuses a key that is not among those it knows.
  def test_a_host_key_that_is_not_known_is_refused
    port, key = server
    _, other = ssh_keypair("other")
    other = other.split.first(2).join(" ")
    assert_raises(SSH::HostKeyMismatch) { session(port, key, verify: :always, known_hosts: [other]).open }
    assert_raises(SSH::HostKeyMismatch) { session(port, key, verify: :accept_new, known_hosts: [other]).open }
  end

  # Sshable gives Net::SSH each of its keys, raw_private_key_1 and _2, so
  # that a key can be rotated. Each is tried in turn.
  def test_each_key_is_tried_in_turn
    port, key = server
    old, = ssh_keypair("old")
    assert_equal "ok\n", session(port, [old, key]).cmd("echo ok")
    assert_raises(SSH::AuthenticationFailed) { session(port, old).open }
  end

  # Net::SSH's timeout: 10 bounds the start of a session. A server that
  # never answers is given up at that time.
  def test_a_server_that_says_nothing_is_given_up
    silent = TCPServer.new("127.0.0.1", 0)
    @closers << -> { silent.close }
    socket = TCPSocket.new("127.0.0.1", silent.addr[1])
    ssh = SSH.new(socket, "anyone", keys: [server[1]], timeout: 0.5)
    socket.close
    @closers << -> { ssh.close }
    start = now
    assert_raises(SSH::ConnectionTimeout) { ssh.open }
    assert_in_delta 0.5, now - start, 0.3
  end

  # Sshable's keepalive_interval: 3 and keepalive_maxcount: 5 end a
  # session whose server stopped answering, without a command to notice.
  def test_a_server_that_stops_answering_ends_the_session
    key, public_key = ssh_keypair
    pid = nil
    port, = lightsshd(public_key, spawn: lambda { |*command|
      pid = Process.spawn(*command, err: File::NULL)
      @closers << lambda {
        Process.kill(:CONT, pid)
        Process.kill(:KILL, pid)
        Process.wait(pid)
      }
      pid
    })
    ssh = session(port, key, keepalive_interval: 1, keepalive_maxcount: 2).open
    assert ssh.live?
    Process.kill(:STOP, pid)
    start = now
    ssh.io.wait_readable(10)
    eventually(within: 10) { !ssh.live? }
    assert_operator now - start, :<, 6
    assert_raises(SSH::Disconnect) { ssh.cmd("true") }
  end

  # Sshable's live_session? sees that the server closed the session, and
  # connect makes a new one.
  def test_a_session_that_the_server_ends_is_not_live
    key, public_key = ssh_keypair
    port, _, pid = lightsshd(public_key, spawn: lambda { |*command|
      Process.spawn(*command, err: File::NULL).tap { |p| @closers << -> { Process.wait(p) } }
    })
    ssh = session(port, key).open
    assert ssh.live?
    Process.kill(:KILL, pid)
    eventually { !ssh.live? }
  end

  # The monitor runs many sessions. Here one thread runs 200 commands at
  # once, on 20 sessions, with one select loop, and a deadline for each.
  def test_one_loop_runs_many_commands_with_deadlines
    port, key = server
    sessions = Array.new(20) { session(port, key) }
    loop = SSH::Loop.new
    done = []
    200.times do |i|
      command = sessions[i % 20].exec(i % 10 == 0 ? "sleep 30" : "echo #{i}")
      loop.add(command, now + 2) { |c| done << c }
    end
    loop.run_once(1) until loop.size.zero?
    assert_equal 200, done.size
    late, ok = done.partition { |c| c.command == "sleep 30" }
    assert_equal 20, late.size
    assert(late.all? { |c| c.exit_code.nil? })
    assert(ok.all? { |c| c.result == "#{c.command.split.last}\n" })
  end

  # Many sessions on one hub have one descriptor each, not two, and each
  # hears only what is its own.
  def test_sessions_tell_one_hub
    key, public_key = ssh_keypair
    port, _, pid = lightsshd(public_key, spawn: lambda { |*command|
      Process.spawn(*command, err: File::NULL).tap { |p| @closers << -> { Process.wait(p) } }
    })
    hub = SSH::Hub.new
    @closers << -> { hub.close }
    fds = Dir.children("/proc/self/fd").size
    sessions = Array.new(8) { session(port, key, hub:) }
    sessions.each { |s| s.open(now + 10) }
    assert_equal 8, hub.size
    # The library keeps the TCP socket and its end of the pair.
    assert_operator Dir.children("/proc/self/fd").size - fds, :<=, 2 * 8
    sessions.each_with_index { |s, i| assert_equal "#{i}\n", s.cmd("echo #{i}", timeout: 5) }
    sessions.pop(2).each(&:close)
    assert_equal 6, hub.size
    Process.kill(:KILL, pid)
    eventually { sessions.none?(&:live?) }
    assert_raises(SSH::Disconnect) { sessions.first.open }
  end

  # PostgresServer, MinioServer and VictoriaMetricsServer forward a local
  # socket over the session with Net::SSH's forward.local, and run its
  # event loop in a thread while the pulse uses it. Here the library
  # forwards, and Ruby runs no loop.
  def test_a_forward_carries_a_stream
    port, key = server
    ssh = session(port, key)
    stream = ssh.forward(host: "10.0.0.1", port: 5432, deadline: now + 5)
    stream.write("ping")
    assert_equal "ping", stream.readpartial(16)
    stream.close
    listener = ssh.forward_listen("#{@dir}/pg.sock", path: "/var/run/postgresql/.s.PGSQL.5432")
    3.times do
      client = UNIXSocket.new("#{@dir}/pg.sock")
      client.write("select 1")
      assert_equal "select 1", client.readpartial(16)
      client.close
    end
    listener.close
    eventually { !File.exist?("#{@dir}/pg.sock") }
  end

  # Sshable#check_for_new_host_keys asks OpenSSH for its host keys
  # (hostkeys-00@openssh.com), and adds those that it proves it holds
  # (hostkeys-prove-00@openssh.com). Only OpenSSH announces its keys.
  def test_openssh_announces_and_proves_its_host_keys
    sshd = ENV["PATH"].split(":").map { |d| File.join(d, "sshd") }.find { |p| File.executable?(p) }
    skip "there is no sshd" unless sshd
    key, public_key = ssh_keypair
    ssh_keypair("host_known")
    ssh_keypair("host_new")
    File.write("#{@dir}/authorized_keys", public_key)
    File.chmod(0o600, "#{@dir}/authorized_keys")
    port = free_tcp_port
    File.write("#{@dir}/sshd_config", <<~CONFIG)
      Port #{port}
      ListenAddress 127.0.0.1
      HostKey #{@dir}/host_known
      HostKey #{@dir}/host_new
      AuthorizedKeysFile #{@dir}/authorized_keys
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      StrictModes no
      PidFile none
    CONFIG
    spawn_fixture(sshd, "-D", "-e", "-f", "#{@dir}/sshd_config", err: File::NULL)
    eventually { TCPSocket.new("127.0.0.1", port).close || true rescue false }
    known_line = File.read("#{@dir}/host_known.pub").split.first(2).join(" ")
    new_line = File.read("#{@dir}/host_new.pub").split.first(2).join(" ")
    user = Etc.getpwuid.name
    socket = TCPSocket.new("127.0.0.1", port)
    ssh = SSH.new(socket, user, keys: [key], known_hosts: [known_line], verify: :always)
    socket.close
    @closers << -> { ssh.close }
    ssh.open(now + 10)
    eventually { ssh.events && !ssh.proven_host_keys.nil? }
    assert ssh.host_keys_matched
    assert_equal [new_line], ssh.proven_host_keys
  end

  # The whole of it through two tunnels of this process: the server is
  # behind a, and b's connection is the session's socket.
  def test_a_session_through_a_tunnel
    port, key = server
    a, b = pair
    listener = a.listen(22)
    relay = Thread.new do
      inside = listener.accept(timeout: 5)
      outside = TCPSocket.new("127.0.0.1", port)
      [Thread.new { IO.copy_stream(inside, outside) rescue nil; outside.close_write rescue nil },
       Thread.new { IO.copy_stream(outside, inside) rescue nil; inside.close_write rescue nil }].each(&:join)
    end
    @closers << -> { relay.kill.join }
    socket = b.connect("10.9.0.1", 22)
    ssh = SSH.new(socket, "anyone", keys: [key])
    socket.close
    @closers << -> { ssh.close }
    assert_equal "through\n", ssh.cmd("echo through", timeout: 10)
    assert_equal 1 << 20, ssh.cmd("head -c #{1 << 20} /dev/zero", timeout: 10).bytesize
  end

  # A session that the tunnel carries with no descriptor between them:
  # the client reads and writes the connection's pair in memory. It
  # opens, runs commands both ways in bulk, ends when its server ends,
  # and takes no descriptor of its own beyond the hub's.
  def test_a_session_through_a_tunnel_in_memory
    port, key = server
    a, b = pair
    listener = a.listen(22)
    relay = Thread.new do
      loop do
        inside = listener.accept(timeout: 5)
        Thread.new do
          outside = TCPSocket.new("127.0.0.1", port)
          [Thread.new { IO.copy_stream(inside, outside) rescue nil; outside.close_write rescue nil },
           Thread.new { IO.copy_stream(outside, inside) rescue nil; inside.close_write rescue nil }].each(&:join)
          [inside, outside].each(&:close)
        end
      end
    end
    @closers << -> { relay.kill.join }
    hub = SSH::Hub.new
    @closers << -> { hub.close }
    fds = Dir.children("/proc/self/fd").size
    sessions = Array.new(4) { SSH.new(b, "anyone", keys: [key], host: "10.9.0.1", hub:) }
    @closers << -> { sessions.each(&:close) }
    sessions.each { |s| s.open(now + 10) }
    # The sessions take none here; the relay on the other tunnel takes
    # two a connection, and one more for the TCP socket to the server.
    assert_operator Dir.children("/proc/self/fd").size - fds, :<=, 4 * 3
    sessions.each_with_index { |s, i| assert_equal "#{i}\n", s.cmd("echo #{i}", timeout: 10) }
    assert_equal 1 << 20, sessions[0].cmd("head -c #{1 << 20} /dev/zero", timeout: 10).bytesize
    assert_equal "x" * (1 << 20), sessions[2].cmd("cat", stdin: "x" * (1 << 20), timeout: 10)
  end

  # A tunnel that cannot make the connection fails the session, with the
  # tunnel's reason.
  def test_a_session_through_a_tunnel_that_cannot_connect
    _, key = server
    _, b = pair
    ssh = SSH.new(b, "anyone", keys: [key], host: "10.9.0.1", port: 2222)
    @closers << -> { ssh.close }
    error = assert_raises(SSH::ConnectionError) { ssh.open(now + 10) }
    assert_match(/tunnel could not connect/, error.message)
  end
end
