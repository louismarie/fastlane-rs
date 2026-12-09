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

- **Current Parity Score:** **33/33 (100.0%)** across Fastfile/Appfile/Matchfile/Deliverfile/Gymfile parsing, `.env.<flavor>` precedence, surgical `Info.plist` & `build.gradle`/`build.gradle.kts` bumpers, real cryptographic **ES256** (`.p8` ECDSA P-256) & **RS256** (`service-account.json` RSA-2048) JWT signing + verification, OpenSSL-compatible `fastlane match` AES-256-CBC certificate vault (cross-verified live against `openssl`), `.mobileprovision` CMS/PKCS#7 plist extraction, iOS `deliver` & Android `supply` metadata validation, `xcodebuild`/`gradle` log parsing to JUnit XML, and full stateful multi-step chunked TestFlight & Google Play HTTP release workflows.
- **Benchmark (`./scripts/bench.sh`, release):**
  - Single binary size: **2.6 MB**, cold CLI startup: **~1.9 ms** (`fastlane-rs --version`).
  - Fastfile DSL parser: **10,000 parses in 152 ms** (**15.2 µs/parse**).
  - Full 33-fixture parity corpus (including real ES256/RS256 signing, 10,000-iter PBKDF2-SHA256 AES-256-CBC, and stateful TCP/HTTP chunked uploads): **25 iterations in ~2.73 s** (**~109 ms/iter**).
- **Test Suite:** **45 tests passing** (`cargo test --workspace`), including 30 core unit/integration tests (with live bidirectional `openssl` cross-interop), 10 `proptest` fuzz & round-trip suites, and 5 CLI parser tests.
- **Modes:**
  - `cargo run -p fastlane_rs-parity -- verify` — runs the Rust engine against all 33 recorded fixtures, live `openssl` cross-interop checks, and stateful local HTTP mock servers; regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p fastlane_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible release latency benchmark.

### Parity Matrix Status

- [x] **Fastfile & Config DSL:** `Fastfile`, `Appfile` (with `for_lane > for_platform > top-level` overrides), `Matchfile`, `Deliverfile`, `Gymfile`, and `.env` / `.env.default` / `.env.<flavor>` (`--env staging,ci`) with exact Fastlane precedence
- [x] **Core Actions & Execution Engine:** `before_all`, `after_all`, `error`, `lane`, `private_lane`, lane-to-lane calls, options, `ENV["KEY"]` interpolation, conditionals, alias normalization (`gym`, `pilot`, `supply`, `deliver`, `scan`, `match`), deterministic `--dry-run` JSON trace
- [x] **Real Cryptographic Auth (Pure Rust):**
  - App Store Connect API **ES256** (ECDSA P-256) RFC 7515 JWT signing from `.p8` PKCS#8 keys + public-key signature verification
  - Google Play Developer API **RS256** (RSA-2048) OAuth2 JWT assertions from `service-account.json` + public-key verification + `/token` exchange
- [x] **OpenSSL-Compatible `fastlane match` Vault & `.mobileprovision` Parser:**
  - Exact OpenSSL `Salted__` AES-256-CBC (`PBKDF2-SHA256` & legacy `EVP_BytesToKey` MD5, raw binary & Base64 `-a` armor) verified bidirectionally against real `openssl`
  - CMS/PKCS#7 `.mobileprovision` XML plist extraction (`UUID`, `TeamIdentifier`, `AppIDName`, `ExpirationDate`, `ProvisionedDevices`, `Entitlements`, profile type classification)
- [x] **Store Metadata Engine (`deliver` / `supply`):**
  - iOS `fastlane/metadata/<locale>/` validation (`name <= 30`, `subtitle <= 30`, `keywords <= 100`, `promotional_text <= 170`, `description <= 4000`, `release_notes <= 4000`, URL checks)
  - Android `fastlane/metadata/android/<locale>/` validation (`title <= 30`, `short_description <= 80`, `full_description <= 4000`, `changelogs/<versionCode>.txt <= 500`)
- [x] **`xcbeautify`-Style Build Log Parser -> JUnit XML:**
  - Parses `xcodebuild` (Swift/Clang warnings, errors, XCTest suites) and `gradle` (Kotlin/Java warnings, failed tasks, unit test suites) into structured summaries and deterministic JUnit XML
- [x] **Stateful Chunked Binary Upload Protocols:**
  - App Store Connect `buildUploads` -> `buildUploadFiles` -> chunked binary `PUT` with `Content-MD5` & `X-Checksum-SHA256` -> commit with composite & file checksums -> TestFlight beta group assignment
  - Google Play OAuth2 `/token` -> `edits.insert` -> binary `bundles.upload` with SHA-256/MD5 -> `tracks.update` (staged rollout `userFraction`, multi-locale release notes) -> `edits.commit`
- [x] **Surgical Version Bumpers:** `Info.plist` XML & Android `build.gradle` / `build.gradle.kts` (Groovy & Kotlin DSL)

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# List platforms, descriptions, and lanes
fastlane-rs lanes --fastfile fastlane/Fastfile

# Execute or dry-run a lane with dotenv flavor (`--env staging`) and inline ENV overrides
fastlane-rs ios beta --fastfile fastlane/Fastfile --dry-run --env staging --env CI=true --json

# Surgically bump iOS Info.plist or Android build.gradle / build.gradle.kts
fastlane-rs bump-plist ios/App/Info.plist --build-number increment --version patch
fastlane-rs bump-gradle android/app/build.gradle.kts --version-code increment --version-name minor

# Sign real ES256 App Store Connect JWT or RS256 Google Play OAuth2 JWT
fastlane-rs sign-jwt --provider asc --key-file AuthKey_ABC123.p8 --key-id ABC123 --issuer-id <uuid>
fastlane-rs sign-jwt --provider gplay --key-file service-account.json

# Encrypt / decrypt OpenSSL-compatible `fastlane match` vault files & inspect `.mobileprovision`
fastlane-rs match-encrypt cert.p12 --output cert.p12.enc --base64 --passphrase "$MATCH_PASSWORD"
fastlane-rs match-decrypt cert.p12.enc --output cert.p12 --passphrase "$MATCH_PASSWORD"
fastlane-rs inspect-profile AppStore_com.example.app.mobileprovision --json

# Validate iOS (`deliver`) and Android (`supply`) metadata directories
fastlane-rs validate-metadata --platform ios --path fastlane/metadata
fastlane-rs validate-metadata --platform android --path fastlane/metadata/android --json

# Parse `xcodebuild` or `gradle` build logs and emit JUnit XML
fastlane-rs parse-log --tool xcodebuild xcodebuild.log --junit build/junit.xml
fastlane-rs parse-log --tool gradle gradle.log --junit build/android-junit.xml --json
```

## Workspace Layout

```text
fastlane-rs/
├── crates/
│   ├── fastlane_rs-core/     # Pure Rust engine (#![forbid(unsafe_code)], zero unwrap/expect) + 40 unit & proptest suites
│   ├── fastlane_rs-cli/      # Single-binary CLI (`fastlane-rs`)
│   └── fastlane_rs-parity/   # Differential parity runner, live OpenSSL & stateful HTTP mock oracles, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # 33 DSL, plist, gradle, ES256/RS256, OpenSSL match, mobileprovision, metadata, log, dotenv & HTTP fixtures
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance benchmark
├── AGENTS.md                 # Rules & workflow for AI coding agents
├── PARITY.md                 # Auto-generated parity scoreboard
└── .github/workflows/
    ├── ci.yml                # Automated CI & parity gate
    └── release.yml           # Multi-platform release matrix + SHA256SUMS
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
