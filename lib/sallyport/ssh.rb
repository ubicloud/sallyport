# frozen_string_literal: true

require "fiddle"
require "socket"

module Sallyport
  # An experiment: an SSH client in Rust, on a connection of a tunnel.
  # ext/sallyport-ssh says what it is. Build it with
  #
  #   cargo build --release --manifest-path ext/sallyport-ssh/Cargo.toml
  #
  # It does not check the server's host key.
  #
  #   socket = tunnel.connect("10.7.0.2", 22)
  #   ssh = Sallyport::SSH.new(socket, "root", "id_ed25519")
  #   ssh.exec!("uname -a")
  #   ssh.close
  class SSH
    module Native
      PATH = File.expand_path("../../ext/sallyport-ssh/target/release/libsallyport_ssh.so", __dir__)
      LIB = Fiddle.dlopen(PATH)
      P = Fiddle::TYPE_VOIDP
      I = Fiddle::TYPE_INT
      Z = Fiddle::TYPE_SIZE_T

      # Each function but describe waits for the server, and lets the GVL
      # go while it does.
      def self.bind(name, args, ret, waits: true)
        Fiddle::Function.new(LIB[name], args, ret, need_gvl: !waits)
      end

      OPEN = bind("sps_open", [I, P, P, P, Z], P)
      DESCRIBE = bind("sps_describe", [P, P, Z], Fiddle::TYPE_VOID, waits: false)
      CLOSE = bind("sps_close", [P], Fiddle::TYPE_VOID)
      EXEC = bind("sps_exec", [P, P, P, P, Z], P)
      WAIT = bind("sps_wait", [P], I)
    end

    Error = Class.new(StandardError)

    # Starts a session on +socket+, which it takes a copy of, so that the
    # caller still closes the socket.
    def initialize(socket, user, key)
      err = Fiddle::Pointer.malloc(256, Fiddle::RUBY_FREE)
      @ptr = Native::OPEN.call(socket.fileno, user, key, err, 256)
      raise Error, err.to_s if @ptr.null?
    end

    def describe
      buf = Fiddle::Pointer.malloc(256, Fiddle::RUBY_FREE)
      Native::DESCRIBE.call(@ptr, buf, 256)
      buf.to_s
    end

    # Runs a command, and yields a socket that writes to its input and
    # reads its output, standard error with it. Returns the command's exit
    # status, once the block has returned and the command has ended.
    def exec(command)
      err = Fiddle::Pointer.malloc(256, Fiddle::RUBY_FREE)
      fd = Fiddle::Pointer.malloc(Fiddle::SIZEOF_INT, Fiddle::RUBY_FREE)
      exec = Native::EXEC.call(@ptr, command, fd, err, 256)
      raise Error, err.to_s if exec.null?

      io = UNIXSocket.for_fd(fd[0, Fiddle::SIZEOF_INT].unpack1("i"))
      io.autoclose = true
      begin
        yield io
      ensure
        io.close
        status = Native::WAIT.call(exec)
      end
      status
    end

    # The command's output, as Net::SSH's exec! gives it.
    def exec!(command)
      out = nil
      exec(command) do |io|
        io.close_write
        out = io.read
      end
      out
    end

    def close
      return if @ptr.nil?

      Native::CLOSE.call(@ptr)
      @ptr = nil
    end

    # What bench/ssh.rb calls of a client.
    class Bench
      def initialize(host, port, key, tunnel)
        @host, @port, @key, @tunnel = host, port, key, tunnel
      end

      def start
        socket = @tunnel&.connect(@host, @port) ||
                 TCPSocket.new(@host, @port).tap { |s| s.setsockopt(:TCP, :NODELAY, 1) }
        [SSH.new(socket, "root", @key), socket]
      end

      def close((ssh, socket))
        ssh.close
        socket.close
      end

      def describe((ssh, _)) = ssh.describe
      def exec((ssh, _), command) = ssh.exec!(command)

      def download((ssh, _), command)
        got = 0
        buf = +""
        ssh.exec(command) do |io|
          io.close_write
          got += buf.bytesize while io.read(1 << 20, buf)
        end
        got
      end

      def upload((ssh, _), command, size)
        chunk = "x" * (1 << 16)
        ssh.exec(command) do |io|
          left = size
          while left.positive?
            n = [left, chunk.bytesize].min
            io.write(n == chunk.bytesize ? chunk : chunk[0, n])
            left -= n
          end
          io.close_write
          io.read
        end
        size
      end
    end
  end
end
