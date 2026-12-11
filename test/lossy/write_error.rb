# frozen_string_literal: true

# Which error a write raises once the tunnel has closed, or once the peer
# has reset the connection, while the pair holds bytes that the tunnel
# has not taken. README.md and Tunnel#close say Errno::EPIPE.
#
#   ruby -w -Ilib test/lossy/write_error.rb [TRIES]
require "sallyport"
Thread.report_on_exception = false

def pair
  (a_key, a_pub), (b_key, b_pub) = [Sallyport.private_key, Sallyport.private_key].map { |k| [k, Sallyport.public_key(k)] }
  a = Sallyport::Tunnel.new(private_key: a_key, addresses: ["10.9.0.1"],
                            peers: [{public_key: b_pub, allowed_ips: ["10.9.0.2/32"]}])
  b = Sallyport::Tunnel.new(private_key: b_key, addresses: ["10.9.0.2"],
                            peers: [{public_key: a_pub, allowed_ips: ["10.9.0.1/32"], endpoint: "127.0.0.1:#{a.listen_port}"}])
  [a, b]
end

def first_write_error(socket)
  loop { socket.write("x" * 65_536) }
rescue SystemCallError, IOError => e
  e.class
end

tries = Integer(ARGV[0] || 10)
seen = {close: Hash.new(0), reset: Hash.new(0)}
tries.times do
  # The tunnel closes while a writer is held: the peer does not read.
  a, b = pair
  listener = a.listen(7)
  client = b.connect("10.9.0.1", 7)
  server = listener.accept(timeout: 5)
  writer = Thread.new { first_write_error(client) }
  sleep 0.3
  b.close(linger: 0)
  seen[:close][writer.value] += 1
  [server, listener].each(&:close)
  a.close
  # The peer resets: it closes with bytes unread, while a writer is held.
  a, b = pair
  listener = a.listen(7)
  client = b.connect("10.9.0.1", 7)
  server = listener.accept(timeout: 5)
  writer = Thread.new { first_write_error(client) }
  sleep 0.3
  server.close
  seen[:reset][writer.value] += 1
  [client, listener].each(&:close)
  [a, b].each(&:close)
end
p seen
