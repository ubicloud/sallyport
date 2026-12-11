# frozen_string_literal: true

require_relative "helper"

# Ruby's part of the model "wake" is Tunnel#close and the calls that ask
# something of the tunnel's thread. Each call is made under the tunnel's
# lock while the tunnel has its handle. Tunnel#close takes the lock,
# takes the handle out of its holder, and has the library free it under
# the lock. This test holds that part to the model. It stands in for the
# library, and stops each thread there where a step of the model begins.
# The closing thread also stops in the holder, before it takes the handle
# out. The test takes Ruby's threads along each step that the model has
# for them. After each step, each thread must be where the model has it,
# and so must the lock, the handle, and whether the library freed it.
#
# In the last state of a way, the test also checks what the model does
# not let a thread do. A thread that the model has wait for the lock
# must wait. A call on a closed tunnel must raise IOError and not reach
# the library. A thread that holds the lock must not take it again, as a
# signal handler would. The closing thread raises in itself once it has
# taken the handle, and the exception must wait until the library has
# freed the handle.
#
# The lines of the model for Ruby's part are in lib/sallyport/tunnel.rb,
# and the rest are in ext/sallyport/src. With the file of the steps that
# `rake conform` has TLC write, the test first checks that its steps are
# those of the model, as Ruby's threads see the model. Without the file,
# it takes its own steps.
class TestWake < Minitest::Test
  include Helper

  # The handle that the library gives the tunnel.
  HANDLE = Object.new
  def HANDLE.null? = false
  HANDLE.freeze

  # The closing thread raises this in itself once it has taken the
  # handle, as another thread could raise in it there.
  class Injected < StandardError; end

  # A schedule knows where each thread of a test is, and what the test
  # lets it do.
  class Schedule
    def initialize
      @lock = Mutex.new
      @moved = ConditionVariable.new
      # The seam that each thread waits at, and whether it held the
      # tunnel's lock there.
      @at = {}
      @owned = {}
      @go = {}
      @ended = []
      @free = false
    end

    # A thread waits at a seam until the test lets it go on, and returns
    # what the test lets it do: :step, :refused or :reenter, or :free once
    # the test lets every thread go on.
    def at(who, seam, owned)
      @lock.synchronize do
        @at[who] = seam
        @owned[who] = owned
        @moved.broadcast
        @moved.wait(@lock) until @free || @go.key?(who)
        @at.delete(who)
        @owned.delete(who)
        @go.delete(who) || :free
      end
    end

    def ended(who)
      @lock.synchronize do
        @ended << who
        @moved.broadcast
      end
    end

    def go(who, what = :step)
      @lock.synchronize do
        raise "#{who} is let go, and it is at no seam" unless @at.key?(who)

        @go[who] = what
        @moved.broadcast
      end
    end

    def free
      @lock.synchronize do
        @free = true
        @moved.broadcast
      end
    end

    # Says whether a thread is at a seam or has ended within +seconds+.
    def still?(who, seconds)
      within(seconds) { !@go.key?(who) && (@at.key?(who) || @ended.include?(who)) }
    end

    # Waits until each thread that was let go has gone on, and each is at
    # a seam or has ended. Returns where each is, and which of them held
    # the tunnel's lock there.
    def settle(everyone)
      settled = within(5) { @go.empty? && everyone.all? { |who| @at.key?(who) || @ended.include?(who) } }
      @lock.synchronize do
        raise "a thread came to no seam in 5 seconds, and the threads are at #{@at}" unless settled

        [everyone.to_h { |who| [who, @ended.include?(who) ? "done" : @at[who]] }, @owned.select { |_, o| o }.keys]
      end
    end

    private

    def within(seconds)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
      @lock.synchronize do
        until yield
          left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          return false unless left.positive?

          @moved.wait(@lock, left)
        end
        true
      end
    end
  end

  # Stands in for the library, which Tunnel reaches as Native.
  module Library
    STATUS = Sallyport::Native::STATUS
    OPEN = ->(*) { HANDLE }
    PORT = ->(_) { 0 }
    CONNECT = ->(handle, *) { Run.now.call(handle, "\0") }
    LISTEN = ->(handle, *) { Run.now.call(handle, "\0") }
    # The thread answers a question with a status, the length of the
    # text, and the text.
    CONNECTIONS = ->(handle) { Run.now.call(handle, [0, 1, "0"].pack("CNa")) }
    CLOSE = ->(handle, _) { Run.now.close(handle) }
  end

  # A schedule holds the threads of this tunnel: a thread for each
  # caller, and one that closes the tunnel.
  class Run
    class << self
      attr_accessor :now
    end

    attr_reader :faults

    def initialize(callers)
      @schedule = schedule = Schedule.new
      @callers = (1..callers).map { |c| "c#{c}" }
      @everyone = [*@callers, "closer"]
      @tunnel = Sallyport::Tunnel.new("")
      # The test watches the tunnel's lock and the holder of its handle.
      # Tunnel#close takes the handle out of the holder. The test stops the closing
      # thread before it does, and has the thread raise in itself after it
      # has.
      @lock = @tunnel.instance_variable_get(:@lock)
      @holder = @tunnel.instance_variable_get(:@holder)
      run = self
      @holder.define_singleton_method(:pop) do |*args|
        schedule.at("closer", "pop", run.owned?)
        handle = super(*args)
        Thread.current.raise(Injected)
        handle
      end
      @freed = false
      @faults = []
      @outcomes = {}
      @threads = @everyone.map { |who| Thread.new { serve(who) } }
    end

    # What a thread of the test does once it is let go: a caller connects,
    # listens or asks how many connections the tunnel has, and the last
    # thread closes the tunnel.
    def serve(who)
      Thread.current.report_on_exception = false
      Thread.current[:who] = who
      return if @schedule.at(who, "idle", false) == :free

      made = case who
             when "closer" then @tunnel.close(linger: 0)
             when "c1" then @tunnel.connect("10.9.0.2", 1001)
             when "c2" then @tunnel.listen(1002)
             else @tunnel.connections
             end
      made.close if made.respond_to?(:close)
      @outcomes[who] = made
    rescue StandardError => e
      @outcomes[who] = e
    ensure
      @schedule.ended(who)
    end

    # This is the library's part of a call that asks something of the
    # tunnel's thread. It returns Ruby's end of a socket pair, or -1 if
    # the tunnel refuses the call. The answer of the thread waits on the
    # pair.
    def call(handle, answer)
      who = Thread.current[:who]
      @faults << "#{who} calls with #{handle.inspect}" unless handle.equal?(HANDLE)
      @faults << "#{who} calls once the handle is freed" if @freed
      what = @schedule.at(who, "push", owned?)
      # A signal handler runs on the thread that it interrupts, and it may
      # close the tunnel. It must not do so under a call of that thread.
      while what == :reenter
        @outcomes[:reentered] = begin
          @tunnel.close(linger: 0)
        rescue ThreadError => e
          e
        end
        what = @schedule.at(who, "push", owned?)
      end
      if what == :refused
        @schedule.at(who, "return", owned?)
        Fiddle.last_error = Errno::ENETDOWN::Errno if Fiddle.respond_to?(:last_error=)
        return -1
      end
      @schedule.at(who, "wake", owned?)
      @schedule.at(who, "return", owned?)
      ours, theirs = UNIXSocket.pair
      ours.write(answer)
      ours.close
      theirs.autoclose = false
      theirs.fileno
    end

    # This is the library's part of Tunnel#close.
    def close(handle)
      @faults << "the closer frees #{handle.inspect}" unless handle.equal?(HANDLE)
      @faults << "the closer frees the handle twice" if @freed
      %w[stop wake join free].each { |seam| @schedule.at("closer", seam, owned?) }
      @freed = true
      @schedule.at("closer", "return", owned?)
    end

    # Says whether this thread holds the tunnel's lock, which is a Mutex
    # unless Tunnel says otherwise.
    def owned? = @lock.respond_to?(:owned?) ? @lock.owned? : @lock.mon_owned?

    # Returns the state that Ruby's part of the model is in.
    def see
      at, owners = @schedule.settle(@everyone)
      mon = if !(@lock.respond_to?(:locked?) ? @lock.locked? : @lock.mon_locked?) then "none"
            elsif owners.size == 1 then owners[0]
            else "a thread at no seam"
            end
      {cpc: at.values_at(*@callers), kpc: at["closer"], mon:, held: !@holder.empty?, freed: @freed}
    end

    # Lets a thread take a step, and returns the state afterwards. Where
    # the step takes a call straight to its return, the call is refused.
    def take(step)
      refused = step[:step] == "CPush" && step[:to][:cpc][@callers.index(step[:who])] == "return"
      @schedule.go(step[:who], refused ? :refused : :step)
      see
    end

    # Lets a thread go on, or has it do +what+, and says whether it comes
    # to a seam or ends within +seconds+.
    def nudge(who, seconds, what = :step)
      @schedule.go(who, what)
      @schedule.still?(who, seconds)
    end

    # Returns what a thread's call returned or raised.
    def outcome(who) = @outcomes[who]

    def status(who) = @threads[@everyone.index(who)].status

    # Lets every thread go on, and waits for each to end.
    def finish
      @schedule.free
      @threads.each { |thread| raise "a thread of the test did not end" unless thread.join(5) }
    ensure
      # The finalizer would have the library free a handle that the
      # tunnel still has.
      ObjectSpace.undefine_finalizer(@tunnel)
    end
  end

  # The steps of Ruby's threads, as they see the model: the steps of the
  # callers and of the closer, in Ruby and in the library. A state is
  # where each caller and the closer is, who holds the lock, whether the
  # tunnel has its handle, and whether the library has freed it. A step
  # of the tunnel's thread changes none of that.
  class Graph
    attr_reader :callers, :start, :steps

    def initialize(callers, start, steps)
      @callers = callers
      @start = start
      @steps = steps
    end

    def self.start(callers)
      {cpc: ["idle"] * callers, kpc: "idle", mon: "none", held: true, freed: false}
    end

    # Returns the steps that tunnel.rb gives Ruby's threads in the model,
    # and those that the library gives them. In the library a caller
    # pushes its command and wakes the thread, or is refused, and the
    # closer has the thread stop and frees the handle.
    def self.of_rules(callers)
      start = start(callers)
      steps = []
      todo = [start]
      seen = {start => true}
      until todo.empty?
        from(todo.shift).each do |step|
          steps << step
          todo << step[:to] unless seen.key?(step[:to])
          seen[step[:to]] = true
        end
      end
      new(callers, start, steps)
    end

    def self.from(state)
      steps = []
      move = ->(who, name, **change) { steps << {who:, step: name, from: state, to: state.merge(change)} }
      state[:cpc].each_with_index do |pc, c|
        who = "c#{c + 1}"
        at = ->(to) { state[:cpc].dup.tap { |cpc| cpc[c] = to } }
        case pc
        when "idle" then move.(who, "CEnter", mon: who, cpc: at.("push")) if state[:mon] == "none" && state[:held]
        when "push"
          move.(who, "CPush", cpc: at.("wake"))
          move.(who, "CPush", cpc: at.("return"))
        when "wake" then move.(who, "CWake", cpc: at.("return"))
        when "return" then move.(who, "CReturn", mon: "none", cpc: at.("done"))
        end
      end
      case state[:kpc]
      when "idle" then move.("closer", "KEnter", mon: "closer", kpc: "pop") if state[:mon] == "none"
      when "pop" then move.("closer", "KPop", held: false, kpc: state[:held] ? "stop" : "return")
      when "stop" then move.("closer", "KStop", kpc: "wake")
      when "wake" then move.("closer", "KWake", kpc: "join")
      when "join" then move.("closer", "KJoin", kpc: "free")
      when "free" then move.("closer", "KFree", freed: true, kpc: "return")
      when "return" then move.("closer", "KReturn", mon: "none", kpc: "done")
      end
      steps
    end

    # Returns the steps of Ruby's threads in a file of the steps of the
    # model, for each number of callers.
    def self.of_file(text)
      graphs = Hash.new { |h, callers| h[callers] = new(callers, nil, []) }
      text.each_line do |line|
        # The steps of the tunnel's thread are left out, as reading them
        # takes most of the time.
        next if line.include?('who |-> "engine"')

        record = value(line.scan(/\[|\]|\|->|"[^"]*"|\w+/))
        graph = graphs[record["callers"]]
        from, to = %w[from to].map { |at| graph.part(record[at]) }
        if record["step"] == "init"
          graph.instance_variable_set(:@start, from)
        else
          graph.steps << {who: record["who"], step: record["step"], from:, to:}
        end
      end
      graphs.values
    end

    # Reads a value as TLC writes it: a record, a string, a number or a
    # truth value.
    def self.value(tokens, at = [0])
      token = tokens[at[0]]
      at[0] += 1
      case token
      when "["
        record = {}
        until tokens[at[0]] == "]"
          name = tokens[at[0]]
          at[0] += 2
          record[name] = value(tokens, at)
        end
        at[0] += 1
        record
      when "TRUE" then true
      when "FALSE" then false
      when /\A"/ then token[1..-2]
      else Integer(token)
      end
    end

    # Takes from a state of the model the part that the threads of Ruby
    # see.
    def part(state)
      cpc = (1..callers).map { |c| state.fetch("cpc").fetch("c#{c}") }
      {cpc:, kpc: state.fetch("kpc"), mon: state.fetch("mon"), held: state.fetch("held"), freed: state.fetch("freed")}
    end

    # Returns, for each step, the steps that lead to it from the start,
    # and the step.
    def ways
      from = @steps.group_by { |step| step[:from] }
      back = {@start => nil}
      todo = [@start]
      until todo.empty?
        state = todo.shift
        from.fetch(state, []).each do |step|
          next if back.key?(step[:to])

          back[step[:to]] = step
          todo << step[:to]
        end
      end
      @steps.map do |step|
        way = [step]
        way.unshift(back[way[0][:from]]) while back[way[0][:from]]
        way
      end
    end
  end

  def test_ruby_takes_each_step_of_the_model_wake
    path = ENV.fetch("SALLYPORT_WAKE_STEPS", nil)
    graphs = [2, 3].map { |callers| Graph.of_rules(callers) }
    if path
      # `rake conform` names the file that TLC wrote. The steps of the
      # model must be those that the test takes.
      text = File.read(path)
      Graph.of_file(text).each do |model|
        rules = graphs.find { |graph| graph.callers == model.callers }
        assert_equal rules.start, model.start
        assert_equal rules.steps.uniq.sort_by(&:to_s), model.steps.uniq.sort_by(&:to_s),
                     "the steps of Ruby's part of the model with #{model.callers} callers"
      end
    end
    Sallyport::Tunnel.const_set(:Native, Library)
    graphs.each do |graph|
      checked = {}
      graph.ways.each do |way|
        # The first way that ends in a state checks what a thread may not
        # do there.
        end_state = way.last[:to]
        replay(graph, way, !checked.key?(end_state))
        checked[end_state] = true
      end
      states = graph.steps.flat_map { |step| [step[:from], step[:to]] }.uniq.size
      puts "#{graph.callers} callers: Ruby's threads take #{graph.steps.size} steps between #{states} states"
    end
    puts "#{text.lines.size} lines, held to #{File.expand_path(path)}" if path
  ensure
    Sallyport::Tunnel.send(:remove_const, :Native) if Sallyport::Tunnel.const_defined?(:Native, false)
  end

  # Brings a new tunnel along a way, and checks the state after each step.
  # With +leaf+, it then checks what the threads may not do in the last
  # state.
  def replay(graph, way, leaf)
    run = Run.now = Run.new(graph.callers)
    assert_equal graph.start, run.see
    way.each_with_index do |step, n|
      now = run.take(step)
      next if now == step[:to] && run.faults.empty?

      done = way[0...n].map { |s| "#{s[:step]} of #{s[:who]}" }
      flunk "after #{done}, #{step[:step]} of #{step[:who]} leads from #{step[:from]} to #{now}, " \
            "where the model has #{step[:to]}#{run.faults}"
    end
    # The closer raises in itself once it has taken the handle, and that
    # waits until the library has freed it.
    assert_kind_of Injected, run.outcome("closer") if way.last[:to][:kpc] == "done"
    way.last[:to][:cpc].each_with_index do |pc, c|
      made = run.outcome("c#{c + 1}")
      assert !made.is_a?(StandardError) || made.is_a?(SystemCallError), "c#{c + 1} raised #{made.inspect}" if pc == "done"
    end
    check_leaf(run, way.last[:to]) if leaf
  ensure
    run&.finish
    assert_empty run.faults if run
  end

  # In a state, a thread that the model does not let take the lock must
  # wait for it. Where the tunnel is closed, the model lets no caller in.
  # Such a caller takes the lock, and then raises IOError without a call.
  # A thread that holds the lock cannot take it again.
  def check_leaf(run, state)
    idle = state[:cpc].each_index.select { |c| state[:cpc][c] == "idle" }.map { |c| "c#{c + 1}" }
    idle << "closer" if state[:kpc] == "idle"
    if state[:mon] == "none"
      idle.each do |who|
        next if who == "closer" || state[:held]

        assert run.nudge(who, 5), "#{who} comes to no seam in #{state}"
        assert_equal "done", run.see[:cpc][who[1..].to_i - 1], "#{who} makes a call in #{state}"
        assert_kind_of IOError, run.outcome(who)
      end
    else
      idle.each do |who|
        refute run.nudge(who, 0.02), "#{who} does not wait for the lock in #{state}"
        assert_equal "sleep", run.status(who)
      end
      calling = state[:cpc].index("push")
      if calling
        assert run.nudge("c#{calling + 1}", 5, :reenter), "c#{calling + 1} does not come back in #{state}"
        assert_kind_of ThreadError, run.outcome(:reentered)
      end
    end
  end
end
