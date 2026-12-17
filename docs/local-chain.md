# Local chain

A directory that stands in for Avail, so the daemon can run a whole
repository on one machine: no light client, no RPC node, no TurboDA key, no
testnet tokens. For development and rehearsals.

**It is not a chain.** There is no consensus, no data availability proof and
no signature on a block. Whoever can write the directory writes history.
Never point a production daemon at one. The daemon logs a warning at start.

## Use

In the daemon config:

```toml
[local_chain]
dir = "/path/to/chain"
block_time_ms = 1000      # optional; this is the default

[turbo_da]
endpoint = "unused"
app_id = 9530             # the app id a submission is for when none is named
```

or `SBO_LOCAL_CHAIN=/path/to/chain` in the environment. `[light_client]` and
`[rpc]` are not used, but the config still needs them (any values, for
example `network = "local"`, `http_port = 7007`, `endpoints = []`,
`timeout_secs = 5`): without them the file does not load, and the daemon
silently falls back to its defaults. `crates/sbo-daemon/tests/preconfirm_e2e.rs`
is a complete working setup.

To accept writes from email identities the node needs its own key, as on any
chain (Genesis Specification, Setting up a repository):

```toml
[node]
key_file = "/path/to/node-key.json"   # {"secret_key": "<hex seed>"}, mode 0600
```

```sh
sbo-daemon --config config.toml local-chain head
sbo-daemon --config config.toml local-chain submit --app-id 9530 genesis.wire
sbo-daemon --config config.toml start --foreground
```

`local-chain submit` prints the block the data lands in. Use that block as
the repository's `first_block`. Everything else is unchanged: `/v1/submit`,
sync, validation, evidence capture and the HTTP API run the same code as on
Avail.

## Things to know

- **Name the chain something that is not a real one**, for example
  `sbo+raw://local:rehearsal:9530/`. A write signed for a real repository's
  URI is a valid write on that repository.
- **Repository state is kept under `~/.sbo/repos/`**, not under the config's
  paths. Run a throwaway daemon with its own `HOME`, or its state outlives
  the chain directory and the next run skips the genesis.
- **Time is real.** A block's timestamp is the wall clock, so DNSSEC evidence
  and certificates are judged as they would be on Avail.
- Several processes can share one directory.

## How it works

- Time is cut into slots of `block_time_ms` from when the directory was
  created (`chain.json`). The head is the last finished slot. Nothing
  produces blocks.
- A submission is appended to the next slot's block (`blocks/<n>.json`), so
  a block at or below the head never changes. A block with no file is empty.
- A submission is `Finalized` once its block is at or below the head.

Code: `crates/sbo-daemon/src/local_chain.rs`.
