# frozen_string_literal: true

require "fiddle"
require "socket"

module Sallyport
  # An experiment: an SSH client in Rust, on a connection of a tunnel or
  # on any stream socket. ext/sallyport/src/ssh.rs says what it is, and
  # bench/ssh.md how it compares with Net::SSH. `rake compile` builds it
  # into the library, with the feature "ssh".
  #
  # No call waits for the server. A session, a command and a forward are
  # each a descriptor, which Ruby waits on as it waits on any other: with
  # a deadline, in IO.select, or in a thread that Thread#kill can reach.
  # Closing one ends what it stands for.
  #
  #   socket = tunnel.connect("10.7.0.2", 22)
  #   ssh = Sallyport::SSH.new(socket, "rhizome", keys: [pem], known_hosts: ["ssh-ed25519 AAAA..."])
  #   socket.close                        # the session has a copy
  #   ssh.cmd("uptime", timeout: 10)      # => "up 3 days..."
  #   ssh.close
  class SSH
    module Native
      # The client is in sallyport's own library when that was built with
      # the feature "ssh" (`rake compile`).
      LIB = Sallyport::Native::LIB
      P = Fiddle::TYPE_VOIDP
      I = Fiddle::TYPE_INT
      Z = Fiddle::TYPE_SIZE_T

      # No function waits, so each keeps the GVL, as sallyport's do.
      def self.bind(name, args, ret)
        Fiddle::Function.new(LIB[name], args, ret)
      end

      OPEN = bind("sps_open", [I, P, P, P, I, I, I, I, P, P, P, Z], I)
      OPEN_TUNNEL = bind("sps_open_tunnel", [P, P, I, P, P, P, I, I, I, I, P, P, P, Z], I)
      CLOSE = bind("sps_close", [P], Fiddle::TYPE_VOID)
      RELEASE = bind("sps_release", [P], Fiddle::TYPE_VOID)
      HUB = bind("sps_hub", [P, P, Z], I)
      HUB_RELEASE = bind("sps_hub_release", [P], Fiddle::TYPE_VOID)
      EXEC = bind("sps_exec", [P, P, P, Z], I)
      FORWARD = bind("sps_forward", [P, P, I, P, P, Z], I)
      FORWARD_LISTEN = bind("sps_forward_listen", [P, P, P, I, P, P, Z], I)
      TASKS = bind("sps_tasks", [], I)

      # Calls a function whose last two arguments are a buffer for the
      # reason that it failed, and raises that reason if it returns -1.
      def self.call(function, *args)
        err = Fiddle::Pointer.malloc(256, Fiddle::RUBY_FREE)
        fd = function.call(*args, err, 256)
        raise Error, err.to_s if fd.negative?

        fd
      end
    end

    # The errors are those that Sshable sorts what goes wrong into.
    Error = Class.new(StandardError)
    # The session did not open, or has ended. As Net::SSH::Disconnect and
    # its kin in Sshable::SSH_CONNECTION_ERRORS are, these are reasons to
    # make a new session.
    ConnectionError = Class.new(Error)
    ConnectionTimeout = Class.new(ConnectionError)
    HostKeyMismatch = Class.new(ConnectionError)
    AuthenticationFailed = Class.new(ConnectionError)
    Disconnect = Class.new(ConnectionError)

    # A command that ran and failed, as Sshable::SshError.
    class CommandError < Error
      attr_reader :stdout, :stderr, :exit_code, :exit_signal

      def initialize(command, stdout, stderr, exit_code, exit_signal)
        @stdout, @stderr, @exit_code, @exit_signal = stdout, stderr, exit_code, exit_signal
        super(prefix + command)
      end

      private def prefix = "command exited with an error: "
    end

    # A command that had no exit status: its deadline passed, or a signal
    # ended it. As Sshable::SshTimeout.
    class CommandTimeout < CommandError
      private def prefix = exit_signal ? "command killed by signal #{exit_signal}: " : "command timed out: "
    end

    KINDS = {"T" => ConnectionTimeout, "K" => HostKeyMismatch, "A" => AuthenticationFailed}.freeze
    VERIFY = {never: 0, accept_new: 1, always: 2}.freeze

    def self.now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    # The descriptor of the session. It is readable when the session has
    # opened, failed, ended, or has news of its host keys.
    attr_reader :io
    # The host key that the server showed, and whether it was new to
    # +known_hosts+, as Sshable's KnownHosts#add learns of a new one.
    attr_reader :host_key, :new_host_key
    # What the server said of its host keys after authentication
    # (hostkeys-00@openssh.com): whether one was known, and the new ones
    # that it proved it holds. Nil until it says so, if it does.
    attr_reader :host_keys_matched, :proven_host_keys

    # Starts a session on a copy of +socket+, so the caller may close
    # +socket+ at once. +keys+ are private keys in the format of OpenSSH,
    # each tried in turn. +verify+ is :accept_new, :always or :never, as
    # in Net::SSH. The handshake and authentication take no more than
    # +timeout+ seconds. A keepalive goes every +keepalive_interval+
    # seconds that the server is quiet, and the session ends when
    # +keepalive_maxcount+ have no answer. These are Sshable's settings.
    #
    # With a +hub+, the session tells the hub what happens to it, and has
    # no descriptor of its own: +io+ is then the hub's. That halves the
    # descriptors of many sessions.
    #
    # +to+ is a connected stream socket, of which the session takes a
    # copy, or a Tunnel, through which the session connects to +port+ of
    # +host+ with no descriptor between the tunnel and the client.
    def initialize(to, user, keys:, known_hosts: [], verify: :accept_new, timeout: 10,
      keepalive_interval: 3, keepalive_maxcount: 5, hub: nil, host: nil, port: 22)
      out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      rest = [user, keys.join("\n"), known_hosts.join("\n"), VERIFY.fetch(verify), (timeout * 1000).to_i,
              keepalive_interval.to_i, keepalive_maxcount.to_i, hub&.ptr, out]
      fd = if to.is_a?(Tunnel)
        raise ArgumentError, "a session through a tunnel needs its host" unless host

        to.calling { |handle| Native.call(Native::OPEN_TUNNEL, handle, host.to_s, Integer(port), *rest) }
      else
        Native.call(Native::OPEN, to.fileno, *rest)
      end
      @ptr = Fiddle::Pointer.new(out[0, Fiddle::SIZEOF_VOIDP].unpack1("J"))
      @state = :opening
      if (@hub = hub)
        @id = fd
        @io = hub.io
        hub.add(@id, self)
      else
        @io = ::Socket.for_fd(fd)
        @io.autoclose = true
      end
    end

    # Waits for the session to open, until the monotonic time +deadline+.
    # Returns self, or raises the reason that it did not open.
    def open(deadline = nil)
      until @state != :opening
        left = deadline && deadline - SSH.now
        raise ConnectionTimeout, "no session by the deadline" if left && left <= 0

        # Another thread may take a hub's messages for this session, so
        # a wait on a hub is short.
        @io.wait_readable(@hub ? [left || 0.05, 0.05].min : left)
        events
      end
      raise @failure if @failure

      self
    end

    def open? = @state == :open

    # Takes in what the session's descriptor has, without waiting. Returns
    # false once the session has ended. A loop calls this when the
    # descriptor is readable.
    def events
      if @hub
        @hub.events
        return @state == :opening || @state == :open
      end
      until @state == :closed || @ended
        message = @io.recv_nonblock(65_536, exception: false)
        break if message == :wait_readable

        # The end reads as nil, or as an empty message.
        message ||= ""
        @ended = true if message.empty?
        handle(message)
      end
      @state == :opening || @state == :open
    end

    # Whether the session can still run commands, as Sshable's
    # live_session? asks of Net::SSH with process(0), but with no I/O but
    # a read of what has arrived.
    def live? = events && @state == :open

    # Starts a command, and returns it at once. +stdin+ is written to it,
    # and then its end. The command may be started before the session has
    # opened, and starts when it does.
    def exec(command, stdin: nil)
      raise Disconnect, "the session is closed" if @state == :closed

      Command.new(command, Native.call(Native::EXEC, @ptr, command), stdin)
    end

    # Runs a command, as Sshable#cmd does: returns its standard output if
    # it exits with 0, and raises CommandError or CommandTimeout if not.
    # The deadline is +timeout+ seconds from now.
    def cmd(command, stdin: nil, timeout: nil)
      command = exec(command, stdin:)
      command.value(timeout && SSH.now + timeout)
    ensure
      # An exception from another thread, as Thread#kill or Timeout
      # raises, closes the channel too.
      command&.close
    end

    # Opens a stream to +port+ of +host+, or to the Unix socket at +path+,
    # as the server reaches them. Returns the stream once the server has
    # opened the channel, or raises.
    def forward(host: nil, port: 0, path: nil, deadline: nil)
      io = UNIXSocket.for_fd(Native.call(Native::FORWARD, @ptr, host, port, path))
      left = deadline && deadline - SSH.now
      unless io.wait_readable(left) && (status = io.read(1)) == "\0"
        reason = status ? io.read : "no channel by the deadline"
        io.close
        raise Error, "the forward was refused: #{reason}"
      end
      io
    end

    # Listens on the Unix socket at +listen+, and forwards each connection
    # to it, as forward does, with no work in Ruby. Returns an object to
    # close, which stops it.
    def forward_listen(listen, host: nil, port: 0, path: nil)
      ::Socket.for_fd(Native.call(Native::FORWARD_LISTEN, @ptr, listen, host, port, path))
    end

    # Ends the session. Commands that run on it end too.
    def close
      return if @state == :closed

      @state = :closed
      Native::CLOSE.call(@ptr)
      @hub ? @hub.delete(@id) : @io.close
      Native::RELEASE.call(@ptr)
    end

    # Runtime tasks alive in the library, for a benchmark.
    def self.tasks = Native::TASKS.call

    # Takes one message of the session's. A hub calls this.
    def handle(message)
      kind, rest = message[0], message.byteslice(1..)
      case kind
      when "O"
        @state = :open
        @new_host_key = rest.getbyte(0) == 1
        @host_key = rest.byteslice(1..)
      when "E"
        @state = :dead
        @failure = KINDS.fetch(rest[0], ConnectionError).new(rest.byteslice(1..))
      when "H"
        @host_keys_matched = rest.getbyte(0) == 1
        @proven_host_keys = rest.byteslice(1..).split("\n")
      when "D", nil
        @failure ||= Disconnect.new(rest || "the session has ended")
        @state = :dead if @state != :closed
      end
    end

    # One descriptor that many sessions tell what happens to them.
    # Reading it hands each message to its session.
    class Hub
      attr_reader :io, :ptr

      def initialize
        out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
        @io = ::Socket.for_fd(Native.call(Native::HUB, out))
        @io.autoclose = true
        @ptr = Fiddle::Pointer.new(out[0, Fiddle::SIZEOF_VOIDP].unpack1("J"))
        @sessions = {}
      end

      def add(id, session) = @sessions[id] = session
      def delete(id) = @sessions.delete(id)
      def size = @sessions.size

      # Takes in what has arrived, without waiting, and hands each
      # message to its session.
      def events
        loop do
          message = @io.recv_nonblock(65_540, exception: false)
          break if message == :wait_readable || message.nil? || message.empty?

          @sessions[message.unpack1("N")]&.handle(message.byteslice(4..))
        end
      end

      # Closes the hub. Close its sessions first.
      def close
        @io.close
        Native::HUB_RELEASE.call(@ptr)
      end
    end

    # A command on a channel of its own. Its descriptor is readable when
    # it has output, a status, or has ended.
    class Command
      attr_reader :command, :io, :stdout, :stderr, :exit_code, :exit_signal

      def initialize(command, fd, stdin)
        @command = command
        @io = ::Socket.for_fd(fd)
        @io.autoclose = true
        @stdout, @stderr = +"", +""
        @input = stdin&.b
        @done = false
        input
      end

      # Writes what it can of the input without waiting. Returns true when
      # all of it is written and its end is sent. A loop calls this when
      # the descriptor is writable, until it returns true.
      def input
        while @input && !@input.empty?
          n = @io.write_nonblock(@input.byteslice(0, 32 << 10), exception: false)
          return false if n == :wait_writable

          @input = @input.byteslice(n..)
        end
        @io.shutdown(::Socket::SHUT_WR) if @input || !@input_ended
        @input, @input_ended = nil, true
        true
      rescue Errno::EPIPE, Errno::ECONNRESET
        @input = nil
        true
      end

      def input? = !@input.nil?

      # Takes in what has arrived, without waiting. Returns true when the
      # command has ended. A loop calls this when the descriptor is
      # readable.
      def output
        until @done
          message = @io.recv_nonblock(65_536, exception: false)
          break if message == :wait_readable

          case message&.[](0)
          when "1" then @stdout << message.byteslice(1..)
          when "2" then @stderr << message.byteslice(1..)
          when "X" then @exit_code = message.byteslice(1, 4).unpack1("N")
          when "G" then @exit_signal = message.byteslice(1..)
          when "E" then @failure = message.byteslice(1..)
          when nil then finish
          end
        end
        @done
      rescue Errno::ECONNRESET
        finish
      end

      def done? = @done

      # Gives up on the command, as Sshable does at its deadline: the
      # channel closes, and the outcome is what had arrived.
      def close
        finish
      end

      # Waits until the command ends or the monotonic time +deadline+
      # passes, and then returns the standard output or raises, as
      # Sshable#cmd does.
      def value(deadline = nil)
        until output
          left = deadline && deadline - SSH.now
          break close if left && left <= 0

          if input?
            IO.select([@io], [@io], nil, left)
            input
          else
            @io.wait_readable(left)
          end
        end
        result
      end

      # The outcome of a command that is done.
      def result
        raise Disconnect, @failure if @failure
        return @stdout if @exit_code&.zero?

        raise (@exit_code ? CommandError : CommandTimeout).new(@command, @stdout, @stderr, @exit_code, @exit_signal)
      end

      private

      def finish
        @done = true
        @io.close unless @io.closed?
      end
    end

    # One thread, one select loop, any number of commands. Each command
    # has a deadline, and the loop waits no longer than the nearest.
    class Loop
      def initialize
        @commands = {}
      end

      def size = @commands.size

      # Adds a command, and the block to call with it when it is done.
      def add(command, deadline = nil, &done)
        @commands[command.io] = [command, deadline, done]
      end

      # Waits for one round of events, no longer than +wait+ seconds.
      def run_once(wait = nil)
        now = SSH.now
        nearest = @commands.each_value.filter_map { |_, deadline, _| deadline }.min
        wait = [wait, nearest && [nearest - now, 0].max].compact.min
        readers = @commands.keys
        writers = @commands.each_value.filter_map { |c, _, _| c.io if c.input? }
        ready, writable, = IO.select(readers, writers, nil, wait)
        writable&.each { |io| @commands[io][0].input }
        ready&.each do |io|
          command, _, done = @commands[io]
          next unless command.output

          @commands.delete(io)
          done.call(command)
        end
        now = SSH.now
        @commands.delete_if do |_, (command, deadline, done)|
          next false unless deadline && deadline <= now

          command.close
          done.call(command)
          true
        end
      end
    end
  end
end
