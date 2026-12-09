# fastlane-rs

> **Independent clean-room Rust reimplementation targeting compatibility with fastlane/fastlane (Ruby).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Single-binary Rust reimplementation of Fastlane for iOS and Android CI/CD pipelines.
**Why:** Ruby runtime startup, Bundler/Gemfile breakage, and slow gem installs break mobile CI pipelines daily.

---

## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

```text
Clone and work on https://github.com/louismarie/fastlane-rs.

1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
3. Pick the highest-priority unimplemented parity category from PARITY.md (or add real edge-case fixtures recorded from the upstream oracle: `bundle exec fastlane <platform> <lane>`).
4. Implement the missing behavior in pure, idiomatic Rust inside `crates/fastlane_rs-core` and wire it into `crates/fastlane_rs-cli`:
   - Zero `unsafe` code, zero `.unwrap()`/`.expect()` in library code, deterministic outputs.
   - Add unit tests, proptest fuzz/property tests, and differential parity cases proving exact behavioral equivalence.
5. Run `./scripts/verify-parity.sh` (which runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the differential parity harness, and updates `PARITY.md`).
6. Do not mark the task done until every gate passes with zero regressions. Open a PR with the before/after PARITY.md diff and benchmark numbers (`./scripts/bench.sh`).
```

---

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/fastlane_rs-parity`) and **property-based stability tests** (`proptest`):

- **Current Parity Score:** **17/17 (100.0%)** across Fastfile/Appfile/Matchfile parsing, execution hooks, surgical `Info.plist` & `build.gradle`/`build.gradle.kts` bumpers, App Store Connect JWT ES256 auth, and live local TCP/HTTP recording mock tests for TestFlight & Google Play Developer APIs.
- **Benchmark (`./scripts/bench.sh`, release):** 100 full 17-fixture parity iterations (including 900 live local TCP/HTTP API requests against recording mock servers) complete in **~462 ms** (**~4.6 ms/iter**, total harness elapsed **~550 ms**).
- **Test Suite:** 32 tests passing (`cargo test --workspace`), including 22 core unit tests, 6 `proptest` fuzz & monotonicity suites, and 4 CLI parser tests.
- **Modes:**
  - `cargo run -p fastlane_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & live local HTTP mock servers, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p fastlane_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible release latency benchmark.

### Parity Matrix Status

- [x] Fastfile / Appfile / Matchfile lexer & parser (`default_platform`, `platform`, `before_all`, `after_all`, `error`, `desc`, `lane`, `private_lane`, lane-to-lane calls, options, `ENV["KEY"]` interpolation, nested hashes & arrays, conditionals)
- [x] Core actions & alias normalization: `increment_build_number`, `increment_version_number`, `increment_version_code`, `build_app`/`gym`, `upload_to_testflight`/`pilot`, `upload_to_play_store`/`supply`, `match`/`sync_code_signing`
- [x] App Store Connect JWT (ES256) header/claims builder & REST API payload parity verified against live local TCP/HTTP recording mock server
- [x] Google Play Developer API OAuth2 service-account assertion & edit/bundle/track/commit payload parity verified against live local TCP/HTTP recording mock server
- [x] Surgical `Info.plist` XML & Android `build.gradle` / `build.gradle.kts` version mutation parity
- [x] Deterministic `--dry-run` execution engine with `before_all` -> lane -> `after_all`, `error` handler on failure, and structured JSON trace

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# List platforms, descriptions, and lanes
fastlane-rs lanes --fastfile fastlane/Fastfile

# Execute or dry-run a lane with ENV injection and structured JSON trace
fastlane-rs ios beta --fastfile fastlane/Fastfile --dry-run --env CI=true --env SCHEME=MyApp --json

# Surgically bump iOS Info.plist (preserves comments, formatting, and nested dicts)
fastlane-rs bump-plist ios/App/Info.plist --build-number 43 --version 1.2.4
fastlane-rs bump-plist ios/App/Info.plist --build-number increment --version patch

# Surgically bump Android build.gradle or build.gradle.kts (Groovy & Kotlin DSL)
fastlane-rs bump-gradle android/app/build.gradle.kts --version-code 101 --version-name 2.5.0
fastlane-rs bump-gradle android/app/build.gradle --version-code increment --version-name minor
```

## Workspace Layout

```text
fastlane-rs/
├── crates/
│   ├── fastlane_rs-core/     # Pure Rust engine (#![forbid(unsafe_code)], zero unwrap/expect) + unit & proptest suites
│   ├── fastlane_rs-cli/      # Drop-in CLI binary (`fastlane-rs`)
│   └── fastlane_rs-parity/   # Differential parity runner, live HTTP mock oracle, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # 17 realistic DSL, plist, gradle, JWT, and live HTTP mock fixtures
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance benchmark
├── AGENTS.md                 # Rules & workflow for AI coding agents
├── PARITY.md                 # Auto-generated parity scoreboard
└── .github/workflows/ci.yml  # Automated CI gate
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
