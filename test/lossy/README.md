# Linux's TCP through a lossy path

`kernel.rb` puts `relay.rb` between a tunnel's UDP socket and that of
`tmp/bin/kernelpeer` (wireguard-go and Linux's TCP in a network
namespace), and runs seeded rounds of jobs round the fixture's ring: the
kernel is the TCP server of each connection that the tunnel makes, and
the TCP client of each that it accepts. The relay drops, duplicates,
reorders, delays, rate-limits and blackholes datagrams for a hostile
period, and then turns clean. The jobs are bulk transfers each way and
both ways at once, ping-pong, small writes, half-closes in each order,
closes with bytes unread at each end, `close_read`, readers that pause,
long idle periods and bursts of connections.

    bundle exec rake compile
    go build -C test/support/kernelpeer -o "$PWD/tmp/bin/kernelpeer" .
    sudo env "PATH=$PATH" ruby -w -Ilib test/lossy/kernel.rb SEED ROUNDS [LOGDIR]

Each broken oracle prints a line that begins with `FINDING` and names
the round's seed and its path; `LOSSY_ROUND=SEED` runs that round alone,
which replays its choices though not their timing. `LOSSY_KINDS=a,b`
limits the jobs to those kinds, `LOSSY_BURST=0` leaves out the burst,
`LOSSY_HOSTILE_MAX` bounds the hostile period, `LOSSY_STALL` is how long
after the path turns clean a job must have ended (130 s by default,
past Linux's longest retransmission timeout), `LOSSY_BUDGET` starts no
round after that many seconds and `LOSSY_PRINT=1` prints the snapshots
(the tunnel's trace, and `ss` in the namespace) into the log. A round's
logs are in LOGDIR/rSEED. `KERNELPEER_DIAL_TIMEOUT` gives the fixture's
dials longer than its 10 s, which a lossy path needs.

On the branch hunt/linux-lossy, `.github/workflows/check.yml` runs only
this, on four runners with a seed each.
