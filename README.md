# fastlane-rs — Fastlane-compatible mobile CI for iOS and Android in Rust

[![CI and parity checks](https://github.com/louismarie/fastlane-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/louismarie/fastlane-rs/actions/workflows/ci.yml) · [CLI reference](REFERENCE.md) · [Compatibility report](PARITY.md) · [MIT license](LICENSE)

Read a Fastfile, inspect its lanes and dry-run a mobile release before starting an Xcode or Gradle build. Check signing metadata, localization and app packages from the same CLI.

**Discover 1,000 iOS lanes in 6.12 ms** on a GitHub Actions runner. Median of nine runs with the release binary.

[![Fastfile lane discovery benchmark. 10 lanes in 1.68 ms, 100 lanes in 1.99 ms, 1,000 lanes in 6.12 ms.](benchmarks/latency.svg)](benchmarks/samples.json)

## List Fastfile lanes

With stable Rust and Cargo installed, run these commands in a POSIX shell.

```sh
git clone https://github.com/louismarie/fastlane-rs.git
cd fastlane-rs
cargo build --locked --release --bin fastlane-rs
./target/release/fastlane-rs lanes --fastfile examples/Fastfile
```

Look for the `beta` and `release` lanes. Listing them does not run Xcode or upload a build.

[Example inputs](examples/) · [More commands and examples](REFERENCE.md)

## Performance benchmark

Each generated lane calls `build_app` with a different scheme. The benchmark verifies every lane name. It excludes compilation, signing and store uploads.

| Input | Median | Min–max |
|:---|---:|---:|
| 10 lanes | 1.68 ms | 1.64–1.72 ms |
| 100 lanes | 1.99 ms | 1.94–2.08 ms |
| 1,000 lanes | 6.12 ms | 6.00–6.24 ms |

[GitHub Actions run](https://github.com/louismarie/fastlane-rs/actions/runs/49000228740) · [Raw timings](benchmarks/samples.json) · [Benchmark script](scripts/benchmark.py) · [Source at measurement](https://github.com/louismarie/fastlane-rs/tree/2c56cc502a673585c36e0385ab77c986110624c3)

Measured on 2026-12-12 with AMD EPYC 7763 64-Core Processor, Linux x86_64 and Rust 1.100.1. Each size gets one warm-up and nine timed processes. Elapsed time includes CLI startup, file I/O and output. Compilation, input generation and result checks happen outside the timer. Runner load and filesystem caching can affect results.

To repeat after building, use Python 3.9+ or [run the workflow](https://github.com/louismarie/fastlane-rs/actions/workflows/benchmark.yml).

```sh
python3 scripts/benchmark.py
```

The script saves `samples.json` and `latency.svg` under `target/benchmark/`.

## Compatibility and limits

316 recorded cases cover the Fastfile DSL, package inspection and mocked store interactions. Ruby metaprogramming, third-party actions and real store submissions need separate checks.

[Browse test cases](parity/manifest.json) · [Read the results](PARITY.md) · [Verification script](scripts/verify-parity.sh)

This independent project has no affiliation with the upstream developers or trademark owners.
