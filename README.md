<p align="center">
  <img src="assets/crucible_logo.png" alt="Crucible" width="400">
</p>

<p align="center">
  <strong>Coverage-guided fuzzing framework for Solana smart contracts</strong>
</p>

<p align="center">
  Built on <a href="https://github.com/AFLplusplus/LibAFL">LibAFL</a> and <a href="https://github.com/LiteSVM/litesvm/releases/tag/v0.15.2">LiteSVM 0.15.2</a> for fast, local transaction simulation with edge-level coverage tracking.
</p>

---

Many serious Solana bugs are not caused by a single malformed input. They come from valid sequences of valid instructions that leave a program in an invalid state, and unit and integration tests rarely reach them. A five-instruction "phantom stake" bug sat in Solana's native Stake program for years: delegation weight that kept counting after the SOL backing it had been withdrawn. Crucible is a Solana fuzzing tool that looks for this kind of bug by mutating instruction sequences and their typed parameters under coverage-guided feedback. It rediscovered the phantom stake bug from scratch in seconds.

Crucible enables property-based testing and stateful invariant checking for Solana programs through randomly generated action sequences. Define your program's actions, write invariants, and let the fuzzer find violations. See [how it works](https://blog.asymmetric.re/introducing-crucible-an-invariant-fuzzing-framework-for-solana/).

## Performance

Throughput depends heavily on the target program, tracing mode, state-pool growth, and worker
count. Use a release build and benchmark the actual harness when comparing runtime versions;
historical figures from earlier LiteSVM releases are not representative of 0.15.2.

## Features

- **Works on any compiled Solana program.** Coverage comes from sBPF edge tracing on the LiteSVM execution trace, so no source-side instrumentation or program rebuild is required. Standard Anchor/Codama/Shank IDL is sufficient to generate typed call bindings at compile time. See [IDL Code Generation](docs/idl-gen.md). When no IDL available, calling can still be done with `raw_call()`
- **Concise harness API.** TestContext collapses account construction, signing, instruction encoding, and result parsing into one builder chain: `ctx.program(...).call(...).accounts(...).signers(...).send()`. Helpers cover initial-slot selection (`TestContext::builder()`), time control (`advance_slots`, `warp_to_slot`), account creation, and mint setup. See [API Reference](docs/api-reference.md).
- **Typed-action mutator.** Mutations rewrite typed `Vec<Action>` entries directly. Sequence operations (insert, delete, swap, splice) and parameter rewrites (numeric values biased toward boundaries and declared `#[range(..)]` endpoints, and with `--magic-values` toward the constants the program compares against; see [Magic Values](docs/writing-tests.md#magic-values)) keep every generated input structurally valid. Roughly a 5x improvement in bug discovery rate over `arbitrary`.
- **Stateless mode.** Each iteration clones the post-setup snapshot and executes a full mutated sequence against it. Coverage feedback is per-sequence: sequences that reach a new edge survive into the corpus. 
- **Stateful mode.** Keeps a coverage-indexed pool of live program states and applies one mutated action at a time, picking up where prior iterations left off. Roughly an order-of-magnitude throughput gain over stateless, at the cost of higher memory use as the pool grows with coverage.
- **Crash triage built in.** Findings are minimized with `crucible tmin` and replayed with `crucible show`. Programs compiled with debug symbols produce LCOV reports viewable with `genhtml`. See [Crash Analysis](docs/crash-analysis.md) and [Coverage Reports](docs/coverage.md).

---

## Quick Start

### Install

From source:

```bash
git clone https://github.com/asymmetric-research/crucible
cd crucible
cargo install --path crates/crucible-fuzz-cli
```

### Initialize a fuzz harness

```bash
crucible init <program_name>
```

Defaults to `fuzz/<program_name>/`

### Run a fuzz test

```bash
crucible run <program_name> <test_name> --release
```

---

## Documentation

| Topic | Description |
|-------|-------------|
| [Getting Started](docs/getting-started.md) | Setup, running, project structure, feature flags |
| [LiteSVM 0.15.2 Migration](docs/litesvm-0.15-migration.md) | Runtime behavior, dependency, callback, sysvar, and snapshot changes |
| [IDL Code Generation](docs/idl-gen.md) | Using `crucible-idl-gen` for standalone harnesses |
| [API Reference](docs/api-reference.md) | TestContext API — program loading, accounts, transactions, RPC cloning, time, oracles |
| [Writing Tests](docs/writing-tests.md) | Fixtures, actions, range constraints, magic values, simple & invariant fuzzing, assertion macros |
| [CLI Reference](docs/cli-reference.md) | All `crucible` commands and execution modes |
| [Constraint-Check Engine](docs/constraint-check-engine.md) | `--mutate-accounts` probes, finding labels, replay behavior, false-positive notes |
| [Crash Analysis](docs/crash-analysis.md) | Listing, viewing, replaying, and minimizing crashes |
| [Coverage Reports](docs/coverage.md) | Bytecode & source-level coverage, LCOV, genhtml |
| [Harness Guide](docs/harness-guide.md) | In-depth guide to writing effective fuzz harnesses |

---

## Found with Crucible

- **Phantom stake in Solana's native Stake program.** A five-instruction sequence left delegation weight in place after its backing SOL was withdrawn, which unit and integration tests did not catch. [Write-up](https://blog.asymmetric.re/introducing-crucible-an-invariant-fuzzing-framework-for-solana/)

---

## Why we built it

We build and run Crucible inside our security work at Asymmetric Research. Existing byte-level fuzzers were a poor fit for Solana, where the structure that matters is the order of instructions and the typed parameters of each one. We wanted a fuzzer that worked at that level, so we built one, used it on real programs, and released it. The design is written up here: [Introducing Crucible](https://blog.asymmetric.re/introducing-crucible-an-invariant-fuzzing-framework-for-solana/).

---

## License

Licensed under the [MIT License](LICENSE).
