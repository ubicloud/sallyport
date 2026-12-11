# frozen_string_literal: true

require_relative "helper"

class TestSallyport < Minitest::Test
  def test_the_library_loads_and_is_the_gems_version
    assert_equal Sallyport::VERSION, Sallyport::Native::VERSION.call.to_s
  end

  def test_keys
    private_key = Sallyport.private_key
    public_key = Sallyport.public_key(private_key)
    assert_equal [32, 32], [private_key, public_key].map { |k| k.unpack1("m").bytesize }
    assert_equal [Encoding::UTF_8] * 2, [private_key, public_key].map(&:encoding)
    refute_equal private_key, Sallyport.private_key
    assert_equal public_key, Sallyport.public_key(private_key)
    assert_raises(ArgumentError) { Sallyport.public_key("c2hvcnQ=") }
    assert_raises(ArgumentError) { Sallyport.public_key(nil) }
  end

  # The library reads the key as a C string, which would end at the first
  # NUL. Sallyport.public_key refuses a key that holds one, as Tunnel.new
  # does.
  def test_public_key_refuses_a_nul
    private_key = Sallyport.private_key
    ["#{private_key}\0junk", "\0#{private_key}"].each do |key|
      assert_equal "the key holds a NUL", assert_raises(ArgumentError) { Sallyport.public_key(key) }.message
    end
    e = assert_raises(ArgumentError) { Sallyport::Tunnel.new(private_key: "#{private_key}\0junk", addresses: ["10.9.0.1"]) }
    assert_equal "the configuration holds a NUL", e.message
  end
end
