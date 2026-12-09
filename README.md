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

    - **Oracle:** Fastfile parser & lane planner parity + local HTTP mock servers for App Store Connect API & Google Play Developer API + signing/metadata fixture verification
    - **Modes:**
      - `cargo run -p fastlane_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
      - `cargo run -p fastlane_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
      - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness).
      - `./scripts/bench.sh` — reproducible latency and peak-RSS comparison against upstream.

    ### Parity Matrix Targets

    - [ ] Fastfile / Appfile / Matchfile parsing (platforms, lanes, before_all, after_all, error blocks, lane options, env vars)
- [ ] Core actions: `increment_build_number`, `increment_version_number`, `build_app`/`gym`, `upload_to_testflight`/`pilot`, `upload_to_play_store`/`supply`, `match`
- [ ] App Store Connect JWT (ES256) auth & REST API payload parity verified against local HTTP recording mock
- [ ] Google Play Developer API OAuth2 service-account auth & track upload payload parity
- [ ] Info.plist / Android build.gradle version mutation parity
- [ ] Deterministic dry-run execution plan diffing against upstream Fastlane

    See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

    ## Workspace Layout

    ```text
    fastlane-rs/
    ├── crates/
    │   ├── fastlane_rs-core/     # Pure Rust engine + unit tests + proptest fuzzing
    │   ├── fastlane_rs-cli/      # Drop-in CLI binary (`fastlane-rs`)
    │   └── fastlane_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator
    ├── parity/
    │   ├── manifest.json          # Fixture registry, categories, tolerances
    │   └── fixtures/              # Real inputs & golden oracle outputs
    ├── scripts/
    │   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
    │   └── bench.sh               # Upstream vs Rust performance & RSS benchmark
    ├── AGENTS.md                  # Rules & workflow for AI coding agents
    ├── PARITY.md                  # Auto-generated parity scoreboard
    └── .github/workflows/ci.yml   # Automated CI gate
    ```

    ## Quickstart

    ```bash
    cargo test --workspace
    ./scripts/verify-parity.sh
    ```

    ## License

    [MIT](./LICENSE)
