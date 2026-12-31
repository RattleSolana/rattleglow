# Testnet

These scripts run a cluster of the `node` binary on real machines, one node per machine,
and measure how long blocks take to finalize: first Quantumglow, then upstream Alpenglow on
the same machines, as a baseline. Run on machines in several regions, they answer the
question the white paper's simulations answer from ping data: what the post-quantum changes
cost in latency on a real network.

The baseline is the upstream commit Rattleglow forked from
([qkniep/alpenglow](https://github.com/qkniep/alpenglow) at `6e8cf86`), with BLS signatures,
built from a worktree under `target/alpenglow-baseline`. Both use the same configuration
generator, ports and log lines, and the output of both is timestamped by the same script,
`stamp.py`, so they are measured alike. Set `PROTOCOLS=quantumglow` to run only one.

Nothing here provisions machines; that needs your cloud account and costs money for as long
as the machines run. The scripts only need SSH access to machines that are already there.

## Try it locally first

```bash
testnet/local.sh 4 60
```

This runs four nodes on localhost for 60 s, for each protocol, and prints the same summary
as a real run, in `testnet/results/local-*/summary.txt`. Latencies on one machine say little
about a network, but this checks that everything works.

## Machines

- Linux on x86-64, of the same distribution as the machine that runs the scripts, as that
  machine builds the binary and copies it. Ubuntu 24.04 works.
- At least 2 cores and 4 GB of memory each. Each node derives its own Ax keys when it starts,
  about 0.3 ms per slot on one core.
- Inbound UDP ports 41000 to 41004 open from the other machines, and SSH from yours.
- `python3` installed, which timestamps the nodes' output.
- Clocks in sync. Latencies compare the leader's clock to every other node's, so an offset
  between two clocks shows up in full. Cloud images usually run `chrony` against the
  provider's time service, which keeps clocks within about a millisecond; the script prints
  what each machine reports.

For a geo-distributed run, spread the machines over regions, for example 2 each in North
America, Europe and Asia. Two runs of 5 minutes, one per protocol, on 6 small machines cost
well under a dollar on most providers; delete the machines when you are done.

## Run

List the machines, one per line, as the SSH target and the public IP the other nodes reach
it at:

```text
ubuntu@203.0.113.7 203.0.113.7
ubuntu@198.51.100.4 198.51.100.4
```

Then:

```bash
testnet/run.sh hosts.txt 300
```

For each protocol, the script builds the binary, generates a fresh cluster configuration (new
identity, voting and, for Quantumglow, Ax keys), copies each node its files, starts all nodes
for the given number of seconds, and collects their logs into
`testnet/results/<time>/<protocol>/logs/`. It then deletes the configurations, which hold
secret keys, removes its files from the machines, and writes `summary.txt`.

## What the summary says

For every slot, the latency at a node is the time from the slot's leader starting to produce
the block to that node finalizing the slot, fast (80% of stake in one round) or slow (two
rounds). The leader takes 400 ms to produce a block, so this includes that time. The summary
gives the median and the 90th percentile per node and over all nodes, and how many slots were
produced and skipped, then a table comparing the two protocols.

`testnet/latency.py protocol=DIR ...` reads any directories of logs written through
`stamp.py`, so runs can be analysed again later.

## Limits

- All nodes have equal stake, and every node knows every other one from the start.
- The two protocols run one after the other, so network conditions can differ between them.
  Repeat the run, or swap the order with `PROTOCOLS="alpenglow quantumglow"`, before
  reading much into a small difference.
- The Ax roots come from a file, not a chain, and there is one epoch, so a run lasts at most
  as long as the keys it generates (the scripts generate enough for the run).
- Nodes start voting while they still exchange Ax keys, so the first slots may be skipped.
- This measures this implementation, which is a research prototype: its numbers are not the
  protocol's, and are no prediction for Solana's mainnet.
