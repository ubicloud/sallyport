# frozen_string_literal: true

require "rake/testtask"

desc "Build the Rust library"
task :compile do
  sh "cargo", "build", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml"
end

desc "Run the Rust library's unit tests"
task :unit do
  sh "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml"
end

desc "Run the unit tests that wait for a timer of WireGuard or of TCP to run out"
task :slow do
  sh "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml", "--", "--ignored"
end

desc "Check that each change of a copy in vendor is of a deviation that has a class"
task :deviations do
  sh "tools/deviations", "check"
  # Each project has rustfmt check its layout, so a deviation keeps to
  # it. Without --config-path, rustfmt would lay a copy out as
  # ext/sallyport/rustfmt.toml says.
  sh "cargo", "fmt", "--manifest-path", "ext/sallyport/vendor/smoltcp/Cargo.toml", "--", "--check", "--config-path", "/dev/null"
  sh "cargo", "fmt", "--all", "--manifest-path", "ext/sallyport/vendor/boringtun/Cargo.toml", "--", "--check",
     "--config-path", "/dev/null"
end

desc "Run the tests that smoltcp and boringtun have of their own, on the copies in vendor"
task vendored: :deviations do
  # The copies are changed here, so their tests are run here. Each is
  # built with the crates that a lock file names, and outside its
  # directory. The tests are built without --release, as each project
  # builds its own, so that debug assertions and the checks for
  # overflow are on.
  rest = ["--locked", "--target-dir", "ext/sallyport/target/vendored"]
  # Some tests of smoltcp are built only with a congestion control, and
  # the library is built with one.
  sh "cargo", "test", "--lib", "--features", "socket-tcp-reno,socket-tcp-cubic", "--manifest-path",
     "ext/sallyport/vendor/smoltcp/Cargo.toml", *rest
  sh "cargo", "test", "-p", "boringtun", "--manifest-path", "ext/sallyport/vendor/boringtun/Cargo.toml", *rest
  # Some tests of boringtun move a clock of their own, and are built only
  # with this feature.
  sh "cargo", "test", "-p", "boringtun", "--features", "mock-instant", "--manifest-path",
     "ext/sallyport/vendor/boringtun/Cargo.toml", *rest
end

# Wireproxy is the second implementation that the tests talk to. It is a
# Go program, and its go.mod asks for Go 1.26.
WIREPROXY = "github.com/windtf/wireproxy/cmd/wireproxy@v1.1.3"

desc "Build the programs that the tests run against into tmp/bin (needs Go)"
task :fixtures do
  bin = File.expand_path("tmp/bin", __dir__)
  mkdir_p bin
  sh({"GOBIN" => bin}, "go", "install", WIREPROXY)
  # An SSH server, for Net::SSH to reach through a tunnel.
  sh "go", "build", "-C", "test/support/sshd", "-o", File.join(bin, "sshd"), "."
  # A peer that has the Linux kernel for its TCP. Its tests take root.
  sh "go", "build", "-C", "test/support/kernelpeer", "-o", File.join(bin, "kernelpeer"), "."
end

# VPP is a heavier program to test against, and it is apart from the
# other fixtures. These are fd.io's packages for Ubuntu 24.04. They are
# unpacked into tmp/vpp/root and not installed. test/test_vpp.rb runs
# what is unpacked as root, so each file is held to its SHA-256.
FDIO = "https://packagecloud.io/fdio/release/ubuntu/pool/noble/main"
VPP = "26.10-release"
VPP_PACKAGES = {
  "amd64" => {
    "libvppinfra" => "0e56202cc43bb6829c9157e0fc119c3d643b480bbd380ad561f5d157ff3e39a5",
    "vpp" => "3332807ae036a9a69e37737ca7c1223234d8ff48ae94cf1928ec23094a1a5aca",
    "vpp-plugin-core" => "b6c29db269040ca01a40f69fc41db209a83eed29ae655fc94f877dcc333cc466",
    "vpp-crypto-engines" => "b4b7e66c096a4d1312f3b7ee0e5d558481463b294a927c8d7dd27ba972543165"
  },
  "arm64" => {
    "libvppinfra" => "828e2eb189663d15fe00794a7c64395a96c969535c6dd842648ac61864d701c0",
    "vpp" => "d56b0ff79ca8cfd863b122da6f19c3b1a9880326ec2db813bd7834d0dfabbad5",
    "vpp-plugin-core" => "b4100bb8080cd8ac0967af027cc46bbc63bb7dc2fca1acb6d4df2ce5cb1b8b47",
    "vpp-crypto-engines" => "0dd52f8b62283190e209e37c1212d51afd720e8e79b866402db0c620c0e057e4"
  }
}.freeze

desc "Fetch VPP into tmp/vpp/root (needs curl and dpkg)"
task :vpp do
  require "digest"
  arch = `dpkg --print-architecture`.strip
  packages = VPP_PACKAGES.fetch(arch) { abort "no package of VPP is listed for #{arch.inspect}" }
  version = "#{VPP} #{arch}\n"
  next if File.exist?("tmp/vpp/root/version") && File.read("tmp/vpp/root/version") == version

  # The tree is unpacked beside its place and then moved there, so that a
  # fetch that fails leaves no part of one behind.
  rm_rf "tmp/vpp/new"
  mkdir_p "tmp/vpp/new"
  packages.each do |name, sha256|
    # The repository files a package under the first letter of its name,
    # or under the first four where the name starts with "lib".
    shelf = name[0, name.start_with?("lib") ? 4 : 1]
    deb = "tmp/vpp/#{name}.deb"
    sh "curl", "-sSfL", "-o", deb, "#{FDIO}/#{shelf}/vpp/#{name}_#{VPP}_#{arch}.deb"
    abort "#{deb} is not the file that is expected" unless Digest::SHA256.file(deb).hexdigest == sha256
    sh "dpkg", "-x", deb, "tmp/vpp/new"
  end
  File.write("tmp/vpp/new/version", version)
  rm_rf "tmp/vpp/root"
  mv "tmp/vpp/new", "tmp/vpp/root"
end

# The TLA+ models are in the source, beside the code that they describe.
# tools/tla gathers them and runs TLC, which is this file.
TLA2TOOLS = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
TLA2TOOLS_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

desc "Check the TLA+ models with TLC (needs Java)"
task tla: "tla:tools" do
  # The models are named, so that one that the tool no longer finds is
  # missed.
  sh "tools/tla", "check", "wake", "pairs", "ctls", "conn", "listen", "ack", "isn", "wg"
end

desc "Hold the kernel and the code to what TLC writes of the models (needs Java)"
task conform: %w[tla:tools compile] do
  # TLC writes each step that the module `pair` allows, in each state
  # that the model `pairs` reaches. A unit test makes each step on a
  # socket pair of the kernel.
  sh "tools/tla", "values", "pairs", "Steps"
  pairs = {"SALLYPORT_PAIR_STEPS" => "tmp/tla/pairs.Steps"}
  conform(pairs, "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml",
          "pair::tests", "--", "--show-output")
  # The same, of the module `ctl` in the states that the model `ctls`
  # reaches, on a listener's socket pair of the kernel.
  sh "tools/tla", "values", "ctls", "Steps"
  conform({"SALLYPORT_CTL_STEPS" => "tmp/tla/ctls.Steps"},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml", "ctl::tests",
          "--", "--show-output")
  # TLC writes what the model makes of each state that it reaches, and a
  # unit test gives the code each of those states. Another test takes
  # each state of the pair that the model reaches before our end of the
  # pair is closed. Each must be one that the kernel was held in, unless
  # it is inside a close. A third gives the functions that decide what
  # the loop does to a connection outside a pass each state in which
  # the loop may do it.
  sh "tools/tla", "values", "conn", "Passes"
  sh "tools/tla", "values", "conn", "Stack"
  conform({"SALLYPORT_PASSES" => "tmp/tla/conn.Passes", "SALLYPORT_STACK" => "tmp/tla/conn.Stack", **pairs},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml", "conn::tests",
          "--", "--show-output")
  # A unit test brings a socket of smoltcp to each state in which the
  # loop sends what the socket owes, sweeps the connection or resets it,
  # and holds the stack to what the model says that it does then.
  # Another brings a connection to rest in each state in which it may
  # sleep, where the stack must give it no cause. It has each step that
  # wakes it in the model happen, and holds that the stack then gives it
  # cause for a pass.
  conform({"SALLYPORT_STACK" => "tmp/tla/conn.Stack"},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml",
          "tcp::tests::the_stack_", "--", "--show-output")
  # TLC writes each step that the model `listen` has from each state that
  # it reaches, with the states that the step may lead to. A unit test
  # plays peers and Ruby against a stack that listens, and holds it to
  # those steps.
  sh "tools/tla", "values", "listen", "Moves"
  conform({"SALLYPORT_LISTEN_MOVES" => "tmp/tla/listen.Moves"},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml",
          "tcp::tests::a_listener_does_what_the_model_says", "--", "--show-output")
  # TLC writes each step that the model `wake` has from each state that
  # it reaches, with the thread that takes it. A unit test stops the
  # threads of a tunnel where each step begins, and lets one go at a
  # time, along each step.
  sh "tools/tla", "values", "wake", "Steps"
  conform({"SALLYPORT_WAKE_STEPS" => "tmp/tla/wake.Steps"},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml",
          "engine::tests::the_threads_of_a_tunnel_take_each_step_of_the_model_wake", "--", "--show-output")
  # A Ruby test holds Tunnel#close and the calls that ask something of
  # the thread to Ruby's part of those steps, with a stand-in for the
  # library.
  conform({"SALLYPORT_WAKE_STEPS" => "tmp/tla/wake.Steps"}, "ruby", "-w", "-Ilib", "-Itest", "test/test_wake.rb")
  # TLC writes each step that the model `ack` allows a socket, in each
  # state that it reaches. A test in the copy of smoltcp holds sockets
  # to those steps: two that a path joins, and one that it makes for
  # each step. The test is built with the features that the library
  # asks of smoltcp, so that it is of the code of smoltcp that the
  # library runs. It is built without --release, as the other tests of
  # the copy are.
  sh "tools/tla", "values", "ack", "Steps"
  conform({"TCP_MODEL_STEPS" => "tmp/tla/ack.Steps"},
          "cargo", "test", "--lib", *smoltcp_features, "--manifest-path", "ext/sallyport/vendor/smoltcp/Cargo.toml",
          "--locked", "--target-dir", "ext/sallyport/target/vendored", "socket::tcp::test::model",
          "--", "--ignored", "--show-output")
  # TLC writes what becomes of each SYN that meets a TIME-WAIT of the
  # peer in the model `isn`. A unit test numbers the two connections with
  # the code, and holds the numbers, and each peer's rule for them, to
  # what the model has.
  sh "tools/tla", "values", "isn", "Meets"
  conform({"SALLYPORT_ISN_MEETS" => "tmp/tla/isn.Meets"},
          "cargo", "test", "--release", "--locked", "--manifest-path", "ext/sallyport/Cargo.toml", "isn::tests",
          "--", "--show-output")
end

# The features that the library asks of smoltcp, as options of cargo.
# ext/sallyport/Cargo.toml states them, and cargo reads them from there.
def smoltcp_features
  require "json"
  manifest = IO.popen(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1", "--manifest-path",
                       "ext/sallyport/Cargo.toml"], &:read)
  abort "cargo metadata failed" unless $?.success?
  found = JSON.parse(manifest).fetch("packages").flat_map { |package| package.fetch("dependencies") }
              .select { |dependency| dependency.fetch("name") == "smoltcp" && dependency.fetch("kind").nil? }
  abort "ext/sallyport/Cargo.toml asks for smoltcp #{found.size} times" unless found.size == 1
  default = found[0].fetch("uses_default_features") ? [] : ["--no-default-features"]
  default + ["--features", found[0].fetch("features").join(",")]
end

# Runs tests with files that TLC wrote, each of which a variable names.
# Stops unless a test printed that it held what it tests to each file.
# cargo is told to show what its tests print. A test can pass that read
# no file, and cargo ends well when its filter finds no test. Nothing
# has then been held to the model.
def conform(files, *command)
  files = files.transform_values { |file| File.expand_path(file, __dir__) }
  # Each line is printed when it comes, also to a pipe.
  $stdout.sync = true
  puts "#{files.map { |variable, file| "#{variable}=#{file}" }.join(" ")} #{command.join(" ")}"
  held = []
  IO.popen(files, command, err: [:child, :out]) do |out|
    out.each_line do |line|
      print line
      held |= files.values.select { |file| line.chomp.end_with?("held to #{file}") }
    end
  end
  abort "#{command.first(2).join(" ")} failed" unless $?.success?
  (files.values - held).each { |file| abort "no test printed that it held what it tests to #{file}" }
end

namespace :tla do
  desc "Fetch TLC into tmp (needs curl)"
  task :tools do
    require "digest"
    jar = "tmp/tla2tools.jar"
    next if File.exist?(jar) && Digest::SHA256.file(jar).hexdigest == TLA2TOOLS_SHA256

    mkdir_p "tmp"
    sh "curl", "-sSfL", "-o", "#{jar}.new", TLA2TOOLS
    abort "#{jar}.new is not the file that is expected" unless Digest::SHA256.file("#{jar}.new").hexdigest == TLA2TOOLS_SHA256
    mv "#{jar}.new", jar
  end

  desc "Check the large variants of the models with TLC (needs Java, and many cores)"
  task large: :tools do
    sh "tools/tla", "large", "conn", "ack"
  end

  desc "Write the models into tmp/tla, and do not check them"
  task :extract do
    sh "tools/tla", "extract"
  end
end

Rake::TestTask.new(test: %i[compile unit]) do |t|
  t.libs << "lib"
  t.test_files = FileList["test/test_*.rb"]
  t.warning = true
end

task default: :test
