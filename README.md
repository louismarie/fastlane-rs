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

- **Current Parity Score:** **316/316 (100.0%)** across iOS & Android localization (i18n) auditing & OASIS XLIFF 1.2 export (`validate-l10n` / `export-xliff` parsing iOS `.strings` UTF-8/UTF-16LE/BE, `.stringsdict` XML/bplist00 plural rules, Xcode 15+ `Localizable.xcstrings` String Catalog JSON with plural/device variations & multi-variable substitutions, and Android `res/values*/strings.xml` `<string>`/`<plurals>`/`<string-array>`/`<xliff:g>`, catching missing keys, runtime-crashing printf/format specifier mismatches `%@`/`%d`/`%lld`/`%1$s`/`%2$.2f`, duplicate keys, empty translations, and App Store/Play metadata char limits `30`/`80`/`100`/`170`/`500`/`4000`, emitting valid OASIS SARIF 2.1.0 & round-trip-verified XLIFF 1.2 XML), Apple Universal Links (`apple-app-site-association` v1 `paths` + v2 `components` `#`/`?`/`NOT`/`exclude`/`substitutionVariables`, 128 KiB CDN limit, `.mobileprovision`/`Info.plist`/`.entitlements` `applinks:` cross-check) & Android App Links (`.well-known/assetlinks.json` `delegate_permission/common.handle_all_urls`, 32-byte colon-hex SHA-256 fingerprint validation, `AndroidManifest.xml` `android:autoVerify="true"` cross-check) verification with `--test-url` route simulation (`validate-deeplinks`), deep binary `.ipa` & `.apk` preflight inspection (`inspect-ipa` for `Info.plist`, CMS `embedded.mobileprovision`, `Frameworks/`, `PlugIns/*.appex`, Mach-O slices, `PrivacyInfo.xcprivacy` & compressed vs uncompressed size breakdown; `inspect-apk` for compiled UTF-8/UTF-16LE binary AXML `AndroidManifest.xml`, `lib/<abi>/*.so` native ABI inventory, v1 JAR SHA-256 integrity & strict v2/v3 APK Signing Block binary parsing, `minSdk`/`targetSdk`/permissions inventory), release-to-release build regression diffing (`diff-builds` across `.ipa`/`.apk`/`.aab` with exact per-component byte deltas, `--max-size-delta-mb` size budget gate, newly added dangerous permissions flagging, `minSdk`/`MinimumOSVersion` change tracking, dropped ABI detection, debuggable & signing-downgrade regression gates), pure-Rust ProGuard/R8 `mapping.txt` parsing & deterministic Android crash stack-trace retracing (`retrace` with class/field/method line-range mappings, multi-level R8 inline frame chain expansion, Kotlin `sourceFile`/`synthesized` JSON annotations, `Caused by:`/`Suppressed:` chains & overloaded-method disambiguation), unified **OASIS SARIF 2.1.0** mobile store-rejection & security auditing (`audit --format sarif` unifying signing, privacy manifest, dependency licenses, StoreKit, screenshots, localization, deep-links, `.ipa`/`.apk`/`.aab` & `diff-builds` into GitHub Code Scanning / GitLab Security-ready SARIF with secret redaction and schema validation), binary `.mobileprovision` CMS/PKCS#7 `SignedData` parsing & signing-matrix cross-verification against `.xcarchive`/`Info.plist`/`.entitlements` + distribution channels (`app-store`/`ad-hoc`/`development`/`enterprise`, X.509 `DeveloperCertificates` SHA-1/SHA-256 thumbprints, `get-task-allow`, wildcard vs explicit App ID, push/associated-domains/app-groups/keychain & UDID checks via `validate-signing`), native pure-Rust PNG (`IHDR` CRC-32 + alpha/`tRNS`) & JPEG (`SOF0`/`SOF2` + CMYK check) App Store Connect & Google Play multi-locale screenshot preflight validation (`validate-screenshots`), deterministic staged release-train rollout gate engine (`1% -> 5% -> 20% -> 50% -> 100%` / `HALTED` / `ROLLED_BACK` driven by crash-free sessions, ANR rate, cold-start p95 regression budget, soak hours & active users with HMAC-SHA256 / ES256 hash-chained signed JSON audit trails via `train evaluate`), complete `.xcarchive` bundle & iOS App Extension (`PlugIns/*.appex`, `AppClips/*.app`, `Watch/*.app`, `dSYMs/*.dSYM` `LC_UUID`, `PrivacyInfo.xcprivacy`, entitlements & root `Info.plist`) inspection (`inspect-xcarchive`), Apple StoreKit 2 `.storekit` JSON configuration auditing (unique product IDs, subscription group integrity, non-overlapping introductory/promotional offer windows, currency consistency & required localizations via `validate-storekit`), Android Play Feature Delivery multi-module `.aab` validation (`base/` + `install-time`/`on-demand`/`conditional` dynamic modules, `BundleConfig.pb` ABI/density/language splits, 64-bit ABI compliance & customizable 150 MB base / 200 MB install-time budgets via `validate-aab`), deterministic SHA-pinned & secret-safe CI/CD workflow generation (`ci-gen --provider github|gitlab|bitrise` with strict POSIX shell quoting, cache keys & artifact uploads), App Store Connect phased release (`ACTIVE`/`PAUSED`/`COMPLETE`/`DELETE`), `ageRatingDeclarations`, `appEncryptionDeclarations`, and `reviewSubmissions` state-machine polling (`release-ios`), Google Play Internal App Sharing (`internalappsharingartifacts`), `countryAvailability` matrix validation & cross-platform release-gate policy checks (`release-android`), pure-Rust mobile supply-chain dependency auditing (`audit-deps` for SwiftPM `Package.resolved` v1/v2/v3, CocoaPods `Podfile.lock`, and Android `gradle/libs.versions.toml` / `gradle.lockfile` with unpinned/branch/dynamic/copyleft license/duplicate-version detection) & deterministic CycloneDX 1.5 JSON SBOM generation (`sbom` with `pkg:swift`, `pkg:cocoapods`, `pkg:maven` PURLs), pure-Rust Android `.aab` Protobuf wire-format decoding (`aapt.pb.XmlNode` `base/manifest/AndroidManifest.xml` & `BundleConfig.pb` split ABI/density/language/texture config with bounded recursion depth & Play release preflight), pure-Rust 64-bit/FAT Universal Mach-O (`LC_UUID`, `LC_BUILD_VERSION`, `LC_ENCRYPTION_INFO_64`, `LC_CODE_SIGNATURE`) & `.ipa` ↔ `.dSYM.zip` per-architecture UUID symbol-matching verifier, incremental App Store Connect (`deliver diff`) & Google Play (`supply diff`) SHA-256 metadata/screenshot diff sync verified over live stateful HTTP mocks, Conventional Commits SemVer bump calculator + grouped Markdown changelog + live GitHub (`set_github_release` + binary asset uploads & 422 upsert) / GitLab (`create_release`) release publishers, end-to-end iOS+Android release pipelines, compiled Android binary AXML (`AndroidManifest.xml` UTF-8 & UTF-16LE string pools, `RES_XML_RESOURCE_MAP_TYPE`, `android:debuggable="true"` Play release-blocker detection & bounds/depth-hardened chunk parser), deep iOS `.ipa` App Extension (`PlugIns/*.appex` `ITMS-90473`/`ITMS-90362` version mismatch, `ITMS-90347` bundle-ID prefix, `ITMS-90683` required `NS*UsageDescription` & `ITSAppUsesNonExemptEncryption` export compliance preflight), TestFlight bulk tester RFC 4180 CSV import & live HTTP sync (`POST /v1/betaTesters` with `409 Conflict` group-attach & `429 Retry-After` recovery), Fastfile lane call-graph analyzer (`lanes --graph` in deterministic Graphviz DOT & JSON with cycle detection, dead private lane detection & canonical action inventory), unified code coverage gates (`fastlane-rs coverage` parsing LCOV, Cobertura XML, and JaCoCo XML with `--min-coverage`, per-file glob thresholds, `--ignore`, Markdown PR summary tables & CI annotations), iOS `AppIcon.appiconset` (`Contents.json` + exact PNG dimensions + opaque 1024×1024 `ITMS-90717` alpha rejection + missing/orphan file detection) & `.entitlements` vs `.mobileprovision` deep validator (catching `ITMS-90046` & `ITMS-90163` offline), Google Play staged rollout lifecycle controls (`halt`/`resume`/`complete`/`promote`) & `inappproducts` batch sync validation, Ruby `Fastfile` migration analyzer (`fastlane-rs migrate`) & project scaffolder (`fastlane-rs init`), Fastfile & full `*file` config ecosystem (`Appfile`, `Matchfile`, `Gymfile`, `Scanfile`, `Deliverfile`, `Supplyfile`, `Snapfile`, `Pluginfile` with `CLI/lane > *file > Appfile` precedence), `before_each`/`after_each`, `lane_context[SharedValues::*]`, lane return values, multi-provider `is_ci`, native secret-redacted CI annotations (GitHub Actions `::error::`, GitLab CI Code Quality JSON, Bitrise, CircleCI), `fastlane-rs doctor` single-command CI preflight, `changelog_from_git_commits`, live Slack Block Kit webhooks, global secret redaction, confined `import()` with cycle detection, `.env.<flavor>` precedence, Apple `PrivacyInfo.xcprivacy` (XML & `bplist00`, standalone/`.ipa`/`.xcframework` Required Reason API validator) & `ExportOptions.plist` parser/generator, real Xcode `project.pbxproj` (OpenStep ASCII Plist) parser & non-destructive mutator preserving UUID comments, real pure-Rust ASN.1 DER/PEM X.509 certificate parser & `.mobileprovision` signing identity verifier (wildcard bundle IDs, Team ID, expiry, entitlements), Android APK/AAB `META-INF/MANIFEST.MF` & `META-INF/*.SF` SHA-256/SHA-1 integrity verifier (tamper, unsigned & missing entry detection), real binary mobile archive inspection, surgical `Info.plist` & `build.gradle`/`build.gradle.kts` parser/mutator, deterministic `gym`/`scan`/`gradle` argv compilation, real cryptographic **ES256** (`.p8` ECDSA P-256) & **RS256** (`service-account.json` RSA-2048) JWT signing + verification, OpenSSL-compatible `fastlane match` AES-256-CBC certificate vault (cross-verified live against `openssl`), iOS `deliver` & Android `supply` metadata + PNG/JPEG screenshot preflight validator (alpha-channel & dimension checks + XSS-safe static HTML preview), `xcodebuild`/`gradle` log parsing + JUnit/Cobertura XML aggregation, and full stateful TestFlight & Google Play HTTP release workflows (including ProGuard/R8 `mapping.txt` & `nativeCode` deobfuscation uploads).
- **Benchmark (`./scripts/bench.sh`, release):**
  - Single binary size: **8.4 MB**, cold CLI startup: **~4 ms** (`fastlane-rs --version`).
  - Fastfile DSL parser: **10,000 parses in 266.69 ms** (**26.67 µs/parse**).
  - Full 316-fixture parity corpus (including iOS `.xcstrings`/`.strings`/`.stringsdict` & Android `strings.xml` localization auditing + printf format-specifier crash detection + OASIS XLIFF 1.2 export round-trips, Apple Universal Links AASA v1/v2 & Android App Links `assetlinks.json` cross-checks + `--test-url` route simulation, deep `.ipa` & `.apk` preflight inspection, release-to-release `diff-builds` size/permission/ABI gates, ProGuard/R8 `mapping.txt` parsing & inline frame retracing, unified OASIS SARIF 2.1.0 store-rejection auditing, binary `.mobileprovision` CMS/PKCS#7 signing-matrix cross-verification, native PNG/JPEG App Store & Google Play screenshot preflight, staged release-train gate evaluations with HMAC-SHA256 & ES256 signed hash-chained audit trails, `.xcarchive` + `.appex`/`AppClips`/`Watch`/`dSYM`/`PrivacyInfo` inspection, StoreKit 2 `.storekit` auditing, Play Feature Delivery multi-module `.aab` split & budget validation, GitHub/GitLab/Bitrise `ci-gen` workflow generation, App Store Connect phased release & `reviewSubmissions` polling, Google Play Internal App Sharing & `countryAvailability` matrix, release-gate policy blocking, SwiftPM/CocoaPods/Gradle dependency auditing & CycloneDX 1.5 SBOM generation, `.aab` protobuf `aapt.pb.XmlNode` & `BundleConfig.pb` decoding, 64-bit/FAT Mach-O `LC_UUID` & `.dSYM.zip` verification, incremental `deliver`/`supply` SHA-256 diff HTTP sync, Conventional Commits SemVer/changelog & GitHub/GitLab live HTTP release publishing, compiled Android binary AXML UTF-8/UTF-16LE parsing, iOS `.ipa` `PlugIns/*.appex` & `ITMS-90683` preflight, TestFlight bulk CSV tester sync with `409`/`429` handling, Fastfile call-graph DOT/JSON analysis, LCOV/Cobertura/JaCoCo coverage gates, `AppIcon.appiconset` & `.entitlements` `ITMS-90046` validation, Play rollout `halt`/`resume`/`complete` + `inappproducts`, Ruby `Fastfile` `migrate`/`init`, `doctor` preflight, `PrivacyInfo.xcprivacy`, `ExportOptions.plist`, APK `MANIFEST.MF` verification, `.pbxproj` mutations, X.509 signing verification, PNG/JPEG preflight, binary `.ipa`/`.aab`/`.apk` inspection, real ES256/RS256 signing, 10,000-iter PBKDF2-SHA256 AES-256-CBC, and stateful TCP/HTTP mock servers): **25 iterations in 11.74 s** (**469.62 ms/iter**).
- **Test Suite:** **154 tests passing** (`PROPTEST_CASES=1000 cargo test --workspace`), including 80 core unit/integration tests (with live bidirectional `openssl` cross-interop, stateful ASC/Google Play/GitHub/GitLab HTTP mocks & real `git log` changelog tests), 59 `proptest` fuzz & property suites (iOS `.xcstrings`/`.strings`/`.stringsdict` & Android `strings.xml` parser fuzzing, printf/format specifier mismatch crash-detection invariants, OASIS XLIFF 1.2 export round-trip & determinism invariants, Apple AASA v1/v2 & Android `assetlinks.json`/`AndroidManifest.xml` parser + URL route-simulation fuzzing, 128 KiB AASA size-cap & 32-byte SHA-256 fingerprint invariants, deep `.ipa`/`.apk` & APK Signing Block v2/v3 parser fuzzing, `diff-builds` size-delta/dangerous-permission/dropped-ABI invariants, ProGuard/R8 `mapping.txt` & stack-trace retracer round-trip fuzzing, OASIS SARIF 2.1.0 builder determinism/schema/secret-redaction invariants, binary `.mobileprovision` CMS/PKCS#7 DER/BER parser & signing-matrix invariants, native PNG/JPEG binary header & alpha/aspect-ratio invariants, staged release-train state-machine monotonicity & signed hash-chain audit verification, `.xcarchive` ZIP/dir/OS-version/bundle-ID-prefix fuzzing, StoreKit `.storekit`/price/ISO-8601 date fuzzing, Play Feature Delivery multi-module `.aab` protobuf round-trip & budget fuzzing, `ci-gen` strict POSIX shell quoting & security invariants across GitHub/GitLab/Bitrise, release-gate policy monotonicity, phased release & age-rating invariants, Play country matrix fuzzing, SwiftPM/CocoaPods/Gradle lockfile fuzzing, PURL & SPDX license expression invariants, CycloneDX 1.5 SBOM order-invariance & schema validation, protobuf wire/varint/depth fuzzing, Mach-O & `.dSYM.zip` binary fuzzing, store metadata/screenshot SHA-256 diff determinism, Conventional Commits/SemVer parser fuzzing, compiled binary AXML UTF-8/UTF-16LE round-trip & corrupt/truncated chunk fuzzing, `.ipa` `PlugIns/*.appex` prefix/version fuzzing, TestFlight RFC 4180 CSV & email deduplication fuzzing, Fastfile call-graph determinism & DOT escaping, LCOV/Cobertura/JaCoCo coverage parsers & globs, `AppIcon.appiconset` & `.entitlements`, Google Play `inappproducts` validation, Ruby `Fastfile` `migrate` analyzer, malformed `PrivacyInfo.xcprivacy`, `ExportOptions.plist` round-trip, APK `MANIFEST.MF` single-bit tamper detection, `*file` & `build.gradle` fuzzing, CI annotation secret redaction, malformed `.pbxproj`, X.509 DER/PEM, PNG/JPEG headers, HTML XSS escaping, secret redaction, corrupt ZIPs/zip bombs, `bplist00`, `.mobileprovision`, Fastfile/import cycles, tampered `match` ciphertext), and 15 CLI parser tests.
- **Modes:**
  - `cargo run -p fastlane_rs-parity -- verify` — runs the Rust engine against all 316 recorded fixtures, live `openssl` cross-interop checks, and stateful local HTTP mock servers; regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p fastlane_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible release latency benchmark.

### Parity Matrix Status

- [x] **Mobile Localization (i18n) Auditor & OASIS XLIFF 1.2 Exporter (`l10n.rs`, `fastlane-rs validate-l10n` / `export-xliff`):**
  - Pure-Rust parsers for iOS `.strings` (UTF-8 / UTF-16LE / UTF-16BE with block/line comments & `\Uxxxx` escapes), iOS `.stringsdict` (XML & binary `bplist00` plural rules), Xcode 15+ `Localizable.xcstrings` String Catalog JSON (`shouldTranslate`, `extractionState`, plural/device `variations`, and multi-variable `substitutions`), and Android `res/values*/strings.xml` (`<string>`, `<plurals>`, `<string-array>`, `<xliff:g>`, `translatable="false"`, `formatted="false"`, and BCP-47 `values-fr-rCA`/`values-b+sr+Latn` mapping)
  - Detects missing keys across target locales, runtime-crashing printf/format specifier mismatches (`%@` vs `%d`, `%lld` vs `%d`, `%@` vs `%s`, `%1$s` vs `%1$d`, `%2$.2f`, extra/missing args, unescaped stray `%` while honoring valid positional reordering `%2$@/%1$d` and `%%`), duplicate keys, empty translations, missing plural `other` fallbacks, mismatched Android `<string-array>` lengths, and App Store/Play metadata character limits (`30`/`80`/`100`/`170`/`500`/`4000`), emitting schema-valid **OASIS SARIF 2.1.0** diagnostics and deterministic **OASIS XLIFF 1.2** XML bundles for translators
- [x] **Apple Universal Links (`apple-app-site-association`) & Android App Links (`assetlinks.json`) Deep-Link Verifier (`deeplinks.rs`, `fastlane-rs validate-deeplinks`):**
  - Validates Apple AASA v1 (`paths`, `NOT ` exclusions, `apps: []`, `appID`) and v2 (`appIDs`, `components` with `/`, `?` string/map, `#`, `exclude`, `caseSensitive`, `substitutionVariables`, `webcredentials`, `appclips`), enforces Apple CDN's 128 KiB file-size cap, detects unreachable shadowed exclusion rules, and cross-checks `TeamID.BundleID` & `applinks:` associated-domains against `.mobileprovision` CMS profiles, `.entitlements`, and `Info.plist`
  - Validates Android `.well-known/assetlinks.json` (`delegate_permission/common.handle_all_urls`, `package_name`, strict 32-byte colon-hex SHA-256 certificate fingerprints catching accidental SHA-1 pastes) cross-checked against `AndroidManifest.xml` (`android:autoVerify="true"`, `VIEW`+`DEFAULT`+`BROWSABLE`), plus offline `--test-url https://...` route simulation across both platforms and OASIS SARIF 2.1.0 output
- [x] **Deep Binary `.ipa` & `.apk` Preflight Inspector & Release-to-Release Build Regression Diff (`artifacts.rs`, `fastlane-rs inspect-ipa` / `inspect-apk` / `diff-builds`):**
  - `inspect-ipa`: parses real `.ipa` ZIP archives (`Payload/*.app/Info.plist` XML & binary `bplist00`, CMS `embedded.mobileprovision`, `Frameworks/`, `PlugIns/*.appex`, Mach-O slices with `LC_UUID`/`LC_BUILD_VERSION`, `PrivacyInfo.xcprivacy`, and exact compressed vs uncompressed size breakdown by component), catching simulator slices (`x86_64`/`i386`), `get-task-allow=true` on App Store profiles, extension version/bundle-ID mismatches, and empty `NS*UsageDescription` keys
  - `inspect-apk`: parses real `.apk` ZIP archives (compiled UTF-8/UTF-16LE binary AXML `AndroidManifest.xml`, `lib/<abi>/*.so` native ABI inventory with 64-bit Play policy enforcement, v1 `META-INF/MANIFEST.MF`+`.SF`+`.RSA` SHA-256 tamper verification, strict v2/v3/v3.1 APK Signing Block binary parser, `minSdk`/`targetSdk`/dangerous permissions inventory & component size breakdown)
  - `diff-builds <old.ipa|.apk|.aab> <new.ipa|.apk|.aab> [--max-size-delta-mb N]`: computes exact archive & per-component compressed/uncompressed byte deltas, flags newly added dangerous permissions (`CAMERA`, `ACCESS_FINE_LOCATION`, `READ_CONTACTS`, `NSLocationAlwaysAndWhenInUseUsageDescription`, etc.), changed `minSdk`/`MinimumOSVersion`, dropped ABIs, `targetSdk` decreases, debuggable regressions, and signing downgrades
- [x] **Pure-Rust ProGuard / R8 `mapping.txt` Parser & Android Stack-Trace Retracer (`retrace.rs`, `fastlane-rs retrace`):**
  - Parses standard ProGuard & R8 `mapping.txt` files (R8 compiler/min_api/map_id headers, `# {"id":"sourceFile","fileName":"..."}` & `synthesized` JSON annotations, class & field renames, method line-range mappings `start:end:ret orig(args):origStart:origEnd -> obf`, and multi-level R8 inline frame chains)
  - Deterministically deobfuscates minified Android crash stack traces (`at ...`, `Caused by:`, `Suppressed:`, `Exception in thread`, inner classes, `Unknown Source`, `Native Method`, overloaded line-range disambiguation & framework passthrough) back to original source classes, methods, files, and exact line numbers
- [x] **Unified OASIS SARIF 2.1.0 Mobile Store-Rejection & Security Auditor (`audit.rs`, `fastlane-rs audit --format sarif`):**
  - Unifies `.mobileprovision` CMS signing matrix, Apple `PrivacyInfo.xcprivacy`, mobile dependency pinning & SPDX license compliance, StoreKit 2 `.storekit`, App Store/Google Play screenshots, binary `.ipa`/`.apk`/`.aab` preflight, and `diff-builds` regression checks into a single byte-for-byte deterministic, schema-validated **OASIS SARIF 2.1.0** report (`ruleId`/`ruleIndex`, `security-severity`, normalized relative URIs, `partialFingerprints` & automatic secret redaction) ready for GitHub Code Scanning and GitLab Security
- [x] **Binary `.mobileprovision` CMS/PKCS#7 Parser & Signing-Matrix Cross-Verifier (`provisioning.rs`, `fastlane-rs validate-signing`):**
  - Pure-Rust ASN.1 DER/BER CMS/PKCS#7 `SignedData` (`1.2.840.113549.1.7.2` -> `1.2.840.113549.1.7.1`, including BER constructed/indefinite-length `OCTET STRING` chunks) parser extracting `UUID`, `Name`, `TeamIdentifier`, `ApplicationIdentifierPrefix`, `CreationDate`, `ExpirationDate`, `ProvisionedDevices` (UDIDs), `ProvisionsAllDevices`, `Entitlements` (`application-identifier`, `aps-environment`, `get-task-allow`, `beta-reports-active`, `keychain-access-groups`, `com.apple.developer.associated-domains`, `com.apple.security.application-groups`), and embedded X.509 `DeveloperCertificates` SHA-1 & SHA-256 thumbprints
  - Cross-checks `.mobileprovision` against `.xcarchive`, `Info.plist`, `.entitlements`/`.xcent`, and distribution channel (`app-store`, `ad-hoc`, `development`, `enterprise`) — catching expired profiles/certs, `get-task-allow=true` on release builds, missing push/associated-domains/app-group/keychain entitlements, wildcard vs explicit bundle-ID mismatches, Team ID mismatches, and missing device UDIDs offline
- [x] **Native PNG/JPEG App Store Connect & Google Play Screenshot Preflight Validator (`screenshots.rs`, `fastlane-rs validate-screenshots`):**
  - Zero-dependency pure-Rust PNG (`IHDR` width/height/color-type/bit-depth/CRC-32 + `tRNS` alpha & `iCCP`/`sRGB` scan) and JPEG (`SOF0`/`SOF1`/`SOF2`/`SOF3` width/height/precision/components + 4-component CMYK rejection) binary header parser
  - Validates multi-locale screenshot & graphic sets against exact Apple App Store Connect display sizes (`1320x2868`, `1290x2796`, `1242x2688`, `2064x2752`, etc., `1024x1024` opaque icon, alpha-channel rejection) and Google Play rules (`16:9`–`9:16` phone/tablet aspect ratio, `320..=3840` px, `1024x500` opaque feature graphic, `512x512` PNG icon, required locales & slot quotas)
- [x] **Automated Staged Release-Train & Rollout Gate Engine (`release_train.rs`, `fastlane-rs train evaluate`):**
  - Deterministic multi-stage rollout state machine (`1% -> 5% -> 20% -> 50% -> 100%` or `HALTED` / `ROLLED_BACK`) driven by crash-free sessions (`>= 99.5%`), ANR rate (`<= 0.47%`), cold-start p95 latency regression budget, minimum soak hours, and minimum active users, with fail-closed NaN/missing-metric safety and operator `resume`/`rollback` controls
  - Emits tamper-evident hash-chained JSON audit trails cryptographically signed with **HMAC-SHA256** or **ES256 (ECDSA P-256)** and verified offline via `fastlane-rs train verify-audit`
- [x] **Real `.xcarchive` Bundle & iOS App Extension Inspector (`xcarchive.rs`, `fastlane-rs inspect-xcarchive`):**
  - Parses complete `.xcarchive` directory trees or `.xcarchive.zip` archives (`Info.plist`, `Products/Applications/*.app/Info.plist`, `PlugIns/*.appex/Info.plist`, `AppClips/*.app`, `Watch/*.app`, `dSYMs/*.dSYM`, `archived-expanded-entitlements.xcent` / `embedded.mobileprovision`) in both XML and binary `bplist00`
  - Verifies every embedded `.appex` (WidgetKit, Notification Service, Notification Content, Share, Action, Intents, Safari Web Extension, Network Extension, App Clip, Watch companion) enforces strict parent `CFBundleIdentifier` prefix (`ITMS-90347`), matching `CFBundleShortVersionString` (`ITMS-90473`) & `CFBundleVersion` (`ITMS-90362`), valid `MinimumOSVersion >= parent`, official `NSExtensionPointIdentifier`, matching per-architecture Mach-O `LC_UUID` in `dSYMs/`, and valid `PrivacyInfo.xcprivacy` presence
- [x] **Apple StoreKit 2 `.storekit` Config Auditor (`storekit.rs`, `fastlane-rs validate-storekit`) & Android Play Feature Delivery `.aab` Budget Validator (`pb.rs`, `fastlane-rs validate-aab`):**
  - Audits `.storekit` JSON configurations: global unique `productID`/`internalID`, subscription group integrity (`subscriptionGroupID`, `groupNumber >= 1`, ISO 8601 `recurringSubscriptionPeriod`), non-overlapping introductory/promotional/win-back offer date windows, currency/price consistency (`paymentMode` vs price, offer <= base price), and required localizations (`--required-locales`)
  - Validates Play Feature Delivery multi-module `.aab` bundles (`base/` + dynamic feature modules): decodes `BundleConfig.pb` + module protobuf manifests (`dist:delivery` `install-time` vs `on-demand` vs `conditional` with `<dist:conditions>`, `<uses-split>`, ABI/density/language splits, 64-bit `arm64-v8a` requirement), and enforces customizable Google Play size budgets (`base <= 150 MiB`, `install-time total <= 200 MiB`, with `on-demand` modules exempt)
- [x] **Deterministic CI/CD Workflow Generator (`ci_gen.rs`, `fastlane-rs ci-gen`):**
  - Inspects `Fastfile` AST platforms (`ios`/`android`), public lanes (skipping `private_lane`), and signing mode (`match` / App Store Connect API key / Android keystore + Play service account), emitting byte-for-byte deterministic, SHA-pinned (`@<40-hex-sha>`), secret-safe GitHub Actions, GitLab CI, and Bitrise YAML workflows with lockfile cache keys, artifact uploads, and strict POSIX shell quoting
- [x] **App Store Connect Phased Release & Review Submission Lifecycle (`store_release.rs`, `fastlane-rs release-ios`):**
  - Live-mock-verified `appStoreVersionPhasedReleases` state machine (`ACTIVE`/`PAUSED`/`COMPLETE`/`DELETE`, rejecting illegal post-complete transitions), `ageRatingDeclarations` offline tier validation (`4+`/`9+`/`12+`/`17+`, `kidsAgeBand` consistency) & live PATCH, `appEncryptionDeclarations` creation & build attachment (`PATCH /v1/builds/{id}`), and `reviewSubmissions` polling (`READY_FOR_REVIEW` -> `WAITING_FOR_REVIEW` -> `IN_REVIEW` -> `COMPLETE` / `UNRESOLVED_ISSUES` / `CANCELED`) with `429`/`503` retries and pre-mutation release-gate policy blocking
- [x] **Google Play Internal App Sharing, Country Matrix & Release-Gate Policy (`store_release.rs`, `fastlane-rs release-android`):**
  - Uploads `.aab` / `.apk` binaries to Play `internalappsharingartifacts/{bundles|apks}` with SHA-256 & Content-MD5 verification, validates `countryTargeting` against Play `countryAvailability/{track}` (catching unavailable countries, malformed ISO 3166-1 alpha-2 codes, duplicates & disallowed `restOfWorld`), and enforces cross-platform release gates (crash-free sessions/users, ANR rate `<= 0.47%`, code coverage, dSYM/privacy checks, license violations, max rollout step) before any store mutation
- [x] **Mobile Dependency Auditor (`supply_chain.rs`, `fastlane-rs audit-deps`) & CycloneDX 1.5 SBOM Generator (`fastlane-rs sbom`):**
  - Pure-Rust parsers (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`) for iOS SwiftPM `Package.resolved` (v1, v2, v3), CocoaPods `Podfile.lock` (subspecs, transitive dependencies, `EXTERNAL SOURCES`, `CHECKOUT OPTIONS`, `SPEC CHECKSUMS`), Android `gradle/libs.versions.toml` (`[versions]`/`[libraries]`/`[plugins]`), and `gradle.lockfile`
  - Detects unpinned/branch/dynamic/`-SNAPSHOT`/local-path dependencies, plaintext `http://` sources, GPL/AGPL/copyleft license violations (`--deny-licenses`, honoring SPDX `OR`/`AND`), and conflicting duplicate versions across configurations, and emits byte-for-byte deterministic, schema-validated **CycloneDX 1.5 JSON SBOMs** with canonical `pkg:swift/...`, `pkg:cocoapods/...`, and `pkg:maven/...` PURLs
- [x] **Real Android `.aab` Protobuf Wire-Format Decoder (`pb.rs`, `fastlane-rs inspect-aab`):**
  - Zero-dependency pure-Rust Protobuf wire decoder (`Varint`, `Fixed64`, `LengthDelimited`, `Fixed32`, zigzag `sint32`/`sint64`, packed varints, strict bounds, field-count & bounded recursion depth `MAX_PROTO_DEPTH = 32`)
  - Decodes real `base/manifest/AndroidManifest.xml` (`aapt.pb.XmlNode`) and `BundleConfig.pb` (`android.bundle.BundleConfig`) directly out of `.aab` ZIP archives — extracting `package`, `versionCode`, `versionName`, `minSdkVersion`, `targetSdkVersion`, `debuggable`, `<uses-permission>`, Android 12+ `android:exported`, and split ABI / density / language / texture config (`negate` & `suffix_stripping`), wired into `fastlane-rs doctor`
- [x] **Real Mach-O `LC_UUID` & `.dSYM` Symbol-Matching Verifier (`macho.rs`, `fastlane-rs verify-dsym`):**
  - Pure-Rust 64-bit / 32-bit Thin (`MH_MAGIC_64`/`MH_MAGIC`) and Universal FAT (`FAT_MAGIC`/`FAT_MAGIC_64`) Mach-O parser walking `LC_UUID`, `LC_BUILD_VERSION`, `LC_VERSION_MIN_*`, `LC_ENCRYPTION_INFO_64`, and `LC_CODE_SIGNATURE`
  - Verifies `.ipa` main executable & embedded `PlugIns/*.appex` / `Frameworks/*.framework` Mach-O `LC_UUID`s against accompanying `.dSYM.zip` DWARF binaries per architecture (`arm64`, `arm64e`, `x86_64`) offline before uploading crash symbols to Sentry, Crashlytics, or App Store Connect (also wired into `fastlane-rs doctor --ipa ... --dsym ...`)
- [x] **Incremental Store Metadata & Screenshot Diff Sync (`store_sync.rs`, `fastlane-rs diff-metadata`):**
  - Computes deterministic local-vs-remote diffs for App Store Connect (`deliver diff`) and Google Play (`supply diff`), skipping unchanged locales and SHA-256-matched screenshots (zero upload HTTP calls for unchanged assets, optional stale screenshot deletion, `429`/`503` retries) verified against live stateful local HTTP mock servers
- [x] **Conventional Commits SemVer Calculator, Grouped Changelog & GitHub/GitLab Release Publisher (`release.rs`, `fastlane-rs release-notes`):**
  - Parses Conventional Commits (`feat`, `fix`, `perf`, `!` & `BREAKING CHANGE:` footers), computes next SemVer (including `0.x.y` breaking-is-minor & prerelease `rc.1 -> rc.2` bumps), generates deterministic grouped Markdown changelogs with compare links, and publishes GitHub (`set_github_release` + binary asset upload + 422 upsert) and GitLab (`create_release` + `assets.links`) releases with secret redaction
- [x] **Compiled Android Binary AXML (`AndroidManifest.xml`) Parser (`fastlane-rs inspect-axml`):**
  - Pure-Rust binary chunk parser (`RES_XML_TYPE 0x0003`, `RES_STRING_POOL_TYPE 0x0001` supporting both UTF-8 & UTF-16LE string pools, `RES_XML_RESOURCE_MAP_TYPE 0x0180`, `START_ELEMENT`/`END_ELEMENT`, typed `Res_value` int/bool/string/reference attributes) with strict bounds, integer-overflow, and depth guards against malformed/adversarial binary chunks
  - Extracts compiled `package`, `android:versionCode`, `android:versionName`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>` list, and blocks release builds setting `android:debuggable="true"` directly from `.apk` archives (also integrated into `fastlane-rs doctor`)
- [x] **Deep iOS `.ipa` App Extension (`PlugIns/*.appex`) & `ITMS` Submission Preflight (`fastlane-rs validate-ipa`):**
  - Inspects embedded `Payload/*.app/PlugIns/*.appex/Info.plist` (XML & `bplist00` Widgets, Share & Notification Extensions) offline to catch `ITMS-90473` (`CFBundleShortVersionString` mismatch), `ITMS-90362` (`CFBundleVersion` mismatch), and `ITMS-90347` (extension `CFBundleIdentifier` not prefixed with `<parent_bundle_id>.`)
  - Catches `ITMS-90683` missing/empty `NS*UsageDescription` purpose strings triggered by embedded frameworks, `UIRequiredDeviceCapabilities`, `UIBackgroundModes`, or entitlements (Camera, Photos, Location, Bluetooth, HealthKit, etc.), plus `ITSAppUsesNonExemptEncryption` / `ITSEncryptionExportComplianceCode` export compliance checks (also integrated into `fastlane-rs doctor`)
- [x] **TestFlight Bulk Tester RFC 4180 CSV Sync (`fastlane-rs import-testers`) & Fastfile Call-Graph (`fastlane-rs lanes --graph`):**
  - Parses RFC 4180 beta tester CSVs (BOM, CRLF, quoted commas & escaped `""`, strict email validation, case-insensitive deduplication with group union merging) and batch-syncs live via App Store Connect `POST /v1/betaTesters` (paginated `betaGroups`, clean `409 Conflict` group-attachment & `429 Retry-After` / `503` retries)
  - Emits deterministic Fastfile lane call-graphs in Graphviz `DOT` and `JSON` (public/private lanes, direct & conditional edges, lifecycle hook calls, canonical cycle detection, unreachable dead private lanes, and canonicalized action inventory across `import()`ed Fastfiles)
- [x] **Unified Code Coverage & Test Telemetry Gate (`fastlane-rs coverage`, `slather`/`xcov`/`jacoco` parity):**
  - Pure-Rust parsers with auto-detection & multi-format merging for **LCOV (`lcov.info`)**, **Cobertura XML**, and **JaCoCo XML**
  - Computes per-file and aggregate line/branch/function coverage percentages, enforces `--min-coverage`, `--min-branch-coverage`, `--min-function-coverage`, `--min-file-coverage`, per-glob `--file-threshold GLOB=PCT`, and `--ignore <glob>`, and emits JSON, Markdown PR summary tables (`--markdown` / `--markdown-out`), and secret-redacted CI annotations (`github`, `gitlab`, `gitlab-json`, `bitrise`, `circleci`)
- [x] **iOS `AppIcon.appiconset` & `.entitlements` Deep Validator (`fastlane-rs validate-appicon`, `fastlane-rs validate-entitlements`):**
  - Validates `AppIcon.appiconset/Contents.json` + PNG pixel dimensions against `size * scale` (including `83.5x83.5@2x = 167x167` and Xcode 14+ single-size universal 1024×1024), verifies mandatory opaque 1024×1024 App Store marketing icon (rejecting RGBA/alpha `ITMS-90717`), and flags missing (`ITMS-90022`) and orphan unreferenced icon files
  - Validates `.entitlements` (XML & `bplist00`: `aps-environment`, `com.apple.developer.associated-domains`, `com.apple.security.application-groups`, `$(AppIdentifierPrefix)` `keychain-access-groups`, `get-task-allow`) against `.mobileprovision` — catching `ITMS-90046` and `ITMS-90163` offline in milliseconds (also wired into `fastlane-rs doctor`)
- [x] **Ruby `Fastfile` Migration Analyzer & Project Scaffolder (`fastlane-rs migrate`, `fastlane-rs init`):**
  - Scans any existing Ruby `Fastfile` (with resilient fallback for arbitrary Ruby syntax such as `require`, `def`, `begin/rescue`, `File.read`), classifies every lane/action as `native`/`supported`/`custom_sh`/`unsupported`, computes exact compatibility %, and prints an actionable migration guide (`--json` or terminal)
  - Scaffolds parse-verified `ios`, `android`, or `cross` `fastlane/` projects (`Fastfile`, `Appfile`, `Matchfile`, `Gymfile`, `Scanfile`, `Supplyfile`, `ExportOptions.plist`, `.env.default`) with overwrite protection
- [x] **Fastfile & Full `*file` Config Ecosystem:** `Fastfile`, `Appfile` (with `for_lane > for_platform > top-level` overrides), `Matchfile`, `Gymfile`, `Scanfile`, `Deliverfile`, `Supplyfile`, `Snapfile`, `Pluginfile` (with strict `CLI/lane kwargs > tool *file > Appfile` precedence), `import("./OtherFastfile")` with strict root confinement & circular-import detection, and `.env` / `.env.default` / `.env.<flavor>` (`--env staging,ci`) with exact Fastlane precedence
- [x] **Single-Command CI Preflight (`fastlane-rs doctor`) & Native CI Annotations:**
  - Checks Fastfile & `*file` syntax, `.pbxproj`, `Info.plist`, `PrivacyInfo.xcprivacy`, `ExportOptions.plist`, `AppIcon.appiconset`, `.entitlements` vs `.mobileprovision`, `build.gradle`/`build.gradle.kts` (`targetSdk` policy & hardcoded signing password detection), X.509 cert + `.mobileprovision` expiry/match, APK/AAB `MANIFEST.MF` integrity, and `deliver`/`supply` metadata + screenshots in one command (`--json` or `--annotations auto|github|gitlab|gitlab-json|bitrise|circleci`)
  - Emits secret-redacted GitHub Actions (`::error file=...::`), GitLab CI Code Quality JSON, Bitrise, and CircleCI annotations
- [x] **Apple Privacy Manifest (`PrivacyInfo.xcprivacy`) & `ExportOptions.plist` (`fastlane-rs privacy-manifest`, `fastlane-rs export-options`):**
  - Parses & validates `PrivacyInfo.xcprivacy` (XML & `bplist00`, standalone, embedded in `.ipa` app + `Frameworks/*.framework`, or `.xcframework` directories) against Apple's official Required Reason API category & reason code tables (`FileTimestamp`, `UserDefaults`, `DiskSpace`, `SystemBootTime`, `ActiveKeyboards`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`)
  - Parses, validates & deterministically generates `ExportOptions.plist` (`app-store-connect`, `ad-hoc`, `development`, `enterprise`, `provisioningProfiles`, `signingStyle`, `teamID`, `stripSwiftSymbols`, deprecated `compileBitcode` checks)
- [x] **Android APK/AAB `META-INF/MANIFEST.MF` Verifier, Gradle `signingConfigs` & ProGuard/R8 Upload (`fastlane-rs verify-apk`):**
  - Verifies JAR/APK v1 `META-INF/MANIFEST.MF` (including 72-byte line folding) and `META-INF/*.SF` SHA-256/SHA-1 entry & section digests, detecting tampered DEX/resource entries, injected unsigned entries, missing signed entries, and modified `MANIFEST.MF`
  - Parses & surgically updates Groovy `build.gradle` and Kotlin `build.gradle.kts` `applicationId`, `compileSdk`/`minSdk`/`targetSdk`, and `signingConfigs` (flagging hardcoded plaintext passwords)
  - Supports Google Play Developer API v3 `edits.deobfuscationfiles.upload` for ProGuard/R8 `mapping.txt` (`proguard`) and native debug symbols (`nativeCode`) with SHA-256/MD5 checksums and `429` retry recovery
- [x] **Core Actions, CI Helpers & Secret Redaction:** `before_all`, `after_all`, `before_each`, `after_each`, `error`, `desc`, `lane`, `private_lane`, lane return values (implicit & `return ... if is_ci`), multi-provider `is_ci`, `changelog_from_git_commits`, live `slack` Block Kit webhooks, `lane_context[SharedValues::*]`, lane-to-lane calls, options, `ENV["KEY"]` interpolation, conditionals, alias normalization (`gym`, `pilot`, `supply`, `deliver`, `scan`, `match`), deterministic `gym`/`scan`/`gradle` argv compilation, deterministic `--dry-run` JSON trace, and global secret redaction (`MATCH_PASSWORD`, PEM private keys, `APP_STORE_CONNECT_API_KEY`, `SLACK_URL`, Bearer/Slack/OAuth tokens)
- [x] **Real Xcode `project.pbxproj` Parser & Non-Destructive Mutator (`fastlane-rs pbxproj`):**
  - Full OpenStep ASCII Plist span-preserving parser & surgical mutator preserving `/* Release */` UUID comments, section headers, and formatting
  - Supports `increment_version_number` (`MARKETING_VERSION`), `increment_build_number` (`CURRENT_PROJECT_VERSION`), `update_app_identifier` (`PRODUCT_BUNDLE_IDENTIFIER`), and `update_code_signing_settings` (`CODE_SIGN_STYLE`, `DEVELOPMENT_TEAM`, `PROVISIONING_PROFILE_SPECIFIER`, `CODE_SIGN_IDENTITY`) with target/configuration scoping
- [x] **Real X.509 Certificate (`cert`) & Provisioning Profile (`sigh`) Signing Verifier (`fastlane-rs verify-signing`):**
  - Pure-Rust ASN.1 DER & PEM X.509 parser (`#![forbid(unsafe_code)]`) extracting Subject CN, Team ID (OU), Serial Number, NotBefore/NotAfter validity window, and SHA-1/SHA-256 fingerprints (cross-verified against `openssl x509`)
  - Pre-build identity verification matching certificates against `.mobileprovision` `DeveloperCertificates`, wildcard bundle IDs (`com.example.*`), Team IDs, expiry windows, and entitlement consistency (`get-task-allow`, `aps-environment`)
- [x] **Real Binary Mobile Archive Inspector (`fastlane-rs inspect`):**
  - `.ipa`: XML & Apple binary `bplist00` `Info.plist`, CMS `embedded.mobileprovision`, and Mach-O Fat/Thin architecture header detection (`arm64`, `arm64e`, `x86_64`, `armv7`)
  - `.aab` / `.apk`: AAPT2 protobuf & binary AXML `AndroidManifest.xml`, `BundleConfig.pb`, `META-INF/*.RSA` & APK Sig Block v2 signing presence, native ABIs, and strict ZIP-bomb / path-traversal protection (32 MiB cap)
- [x] **Real Cryptographic Auth (Pure Rust):**
  - App Store Connect API **ES256** (ECDSA P-256) RFC 7515 JWT signing from `.p8` PKCS#8 keys + public-key signature verification
  - Google Play Developer API **RS256** (RSA-2048) OAuth2 JWT assertions from `service-account.json` + public-key verification + `/token` exchange
- [x] **OpenSSL-Compatible `fastlane match` Vault & `.mobileprovision` Parser:**
  - Exact OpenSSL `Salted__` AES-256-CBC (`PBKDF2-SHA256` & legacy `EVP_BytesToKey` MD5, raw binary & Base64 `-a` armor) verified bidirectionally against real `openssl`
  - CMS/PKCS#7 `.mobileprovision` XML plist extraction (`UUID`, `TeamIdentifier`, `AppIDName`, `ExpirationDate`, `ProvisionedDevices`, `DeveloperCertificates`, `Entitlements`, profile type classification)
- [x] **Store Metadata & Screenshot Preflight (`deliver` / `supply` + `fastlane-rs preflight`):**
  - iOS `fastlane/metadata/<locale>/` validation (`name <= 30`, `subtitle <= 30`, `keywords <= 100`, `promotional_text <= 170`, `description <= 4000`, `release_notes <= 4000`, URL checks) + PNG `IHDR`/`tRNS` alpha-channel rejection & JPEG `SOF0`/`SOF2` App Store slot validation
  - Android `fastlane/metadata/android/<locale>/` validation (`title <= 30`, `short_description <= 80`, `full_description <= 4000`, `changelogs/<versionCode>.txt <= 500`) + Google Play screenshot aspect ratio, `featureGraphic` (`1024x500`), and `icon` (`512x512`) checks
  - Safe, XSS-escaped static HTML5 release preview report generator (blocks `javascript:` URLs)
- [x] **`xcbeautify`-Style Build Log Parser -> JUnit XML & Cobertura Aggregation:**
  - Parses `xcodebuild` (Swift/Clang warnings, errors, XCTest suites) and `gradle` (Kotlin/Java warnings, failed tasks, unit test suites) into structured summaries and deterministic JUnit XML, plus multi-suite JUnit XML & Cobertura XML coverage aggregation
- [x] **Stateful Production Store Upload & Rollout Protocols:**
  - App Store Connect `pilot`: `buildUploads` -> `buildUploadFiles` -> chunked binary `PUT` with `Content-MD5` & `X-Checksum-SHA256` -> commit -> paginated `links.next` external beta groups & builds -> multi-locale `whats_new` sync -> `distribute_external` -> `expire_previous_builds` -> `429 Retry-After` / `503` backoff + idempotent retry
  - Google Play `supply`: OAuth2 `/token` -> `edits.insert` -> binary `bundles.upload` with SHA-256/MD5 -> track promotion (`internal` -> `beta` -> `production`), staged rollout lifecycle controls (`0.1` -> `halt` -> `resume` -> `complete` 100%), `inAppUpdatePriority`, multi-locale release notes (`en-US`, `fr-FR`, `ja-JP`), `draft` vs `completed`, `inappproducts` offline validation & idempotent batch sync (`POST`/`PUT`/skip), and `409`/`429` retry recovery
- [x] **Surgical Version Bumpers:** Xcode `project.pbxproj`, `Info.plist` XML & Android `build.gradle` / `build.gradle.kts` (Groovy & Kotlin DSL)

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Audit iOS .xcstrings/.strings/.stringsdict & Android strings.xml (missing keys, printf crash bugs, store char limits) + SARIF 2.1.0
fastlane-rs validate-l10n --path ios/Resources --required-locales fr,de,ja --ios-metadata fastlane/metadata --format sarif --output build/l10n.sarif

# Export deterministic OASIS XLIFF 1.2 XML bundle for translators (full or --untranslated-only)
fastlane-rs export-xliff --file ios/Localizable.xcstrings --target-locale fr --untranslated-only --output build/fr.xliff

# Validate Apple Universal Links (AASA v1/v2) & Android App Links (assetlinks.json) + cross-checks + --test-url route simulation
fastlane-rs validate-deeplinks --aasa .well-known/apple-app-site-association --assetlinks .well-known/assetlinks.json --profile certs/AppStore.mobileprovision --entitlements ios/App.entitlements --info-plist ios/Info.plist --android-manifest android/app/src/main/AndroidManifest.xml --domain shop.example.test --test-url https://shop.example.test/products/42 --test-url https://shop.example.test/account/logout --format sarif

# Deep binary .ipa & .apk preflight inspection + release-to-release regression diff gate
fastlane-rs inspect-ipa build/MyApp.ipa --json
fastlane-rs inspect-apk app/build/outputs/apk/release/app-release.apk --min-target-sdk 35 --json
fastlane-rs diff-builds releases/v1.0.0.apk releases/v1.1.0.apk --max-size-delta-mb 2.0 --json

# Pure-Rust ProGuard / R8 stack-trace retracing (including multi-level inline frame expansion)
fastlane-rs retrace --mapping app/build/outputs/mapping/release/mapping.txt --trace crash.txt
fastlane-rs retrace --mapping mapping.txt --trace crash.txt --json

# Unified OASIS SARIF 2.1.0 mobile store-rejection & security audit (GitHub Code Scanning / GitLab Security)
fastlane-rs audit --format sarif --profile certs/AppStore.mobileprovision --privacy-manifest ios/PrivacyInfo.xcprivacy --storekit ios/App.storekit --ios-screenshots fastlane/screenshots --ipa build/App.ipa --apk build/app-release.apk --old-build releases/prev.apk --new-build build/app-release.apk --max-size-delta-mb 2.0 --output build/mobile-audit.sarif

# Parse binary CMS/PKCS#7 .mobileprovision & cross-verify against .xcarchive / Info.plist / entitlements + distribution channel
fastlane-rs validate-signing --profile certs/AppStore.mobileprovision --xcarchive build/MyApp.xcarchive --channel app-store --require-explicit-app-id --json
fastlane-rs validate-signing --profile certs/AdHoc.mobileprovision --channel ad-hoc --bundle-id com.example.app --device-udid 00008110-001A2B3C4D5E6F70 --json

# Native pure-Rust PNG/JPEG App Store Connect & Google Play multi-locale screenshot preflight validator
fastlane-rs validate-screenshots --platform ios fastlane/screenshots --required-locales en-US,fr-FR,ja-JP --required-slots APP_IPHONE_69,APP_IPAD_PRO_3GEN_129 --require-icon --json
fastlane-rs validate-screenshots --platform android fastlane/metadata/android --required-locales en-US,fr-FR --require-feature-graphic --require-icon --json

# Initialize, evaluate & cryptographically verify a deterministic staged release train (1% -> 5% -> 20% -> 50% -> 100%)
fastlane-rs train init --train-id android-3.0.0 --platform android --version 3.0.0 --build 300 --start --out build/train.json
fastlane-rs train evaluate --state build/train.json --telemetry build/telemetry.json --es256-key-file AuthKey.p8 --out build/train.json --json
fastlane-rs train verify-audit build/train.json --es256-pub-file AuthKey.pub.pem --json

# Inspect a complete .xcarchive bundle (directory or .xcarchive.zip) for .appex, dSYM LC_UUID, PrivacyInfo & entitlements
fastlane-rs inspect-xcarchive build/MyApp.xcarchive --json

# Audit an Apple StoreKit 2 .storekit JSON configuration (product IDs, groups, offer windows, currency & locales)
fastlane-rs validate-storekit ios/App/StoreKit.storekit --required-locales en_US,fr_FR --expected-currency USD --json

# Validate Android Play Feature Delivery multi-module .aab (dist:delivery, splits & 150 MB / 200 MB Play size budgets)
fastlane-rs validate-aab app/build/outputs/bundle/release/app-release.aab --max-base-mb 150 --max-install-time-mb 200 --require-splits --json

# Generate deterministic, SHA-pinned, secret-safe GitHub Actions, GitLab CI, or Bitrise workflows from your Fastfile
fastlane-rs ci-gen --provider github --fastfile fastlane/Fastfile --output .github/workflows/mobile-ci.yml
fastlane-rs ci-gen --provider gitlab --fastfile fastlane/Fastfile --output .gitlab-ci.yml
fastlane-rs ci-gen --provider bitrise --fastfile fastlane/Fastfile --output bitrise.yml

# Audit iOS (Package.resolved v1/v2/v3, Podfile.lock) & Android (libs.versions.toml, gradle.lockfile) dependencies
fastlane-rs audit-deps --path . --deny-licenses GPL,AGPL-3.0-only --annotations github
fastlane-rs audit-deps --file ios/Package.resolved --file ios/Podfile.lock --file android/gradle/libs.versions.toml --json

# Generate & validate a deterministic CycloneDX 1.5 JSON SBOM (pkg:swift, pkg:cocoapods, pkg:maven)
fastlane-rs sbom --path . --app-name MyApp --app-version 2.4.0 --validate --output build/sbom.cdx.json

# Orchestrate governed App Store Connect phased release, age rating, encryption & reviewSubmissions polling
fastlane-rs release-ios --app-id app-123 --version-id ver-456 --phased-release active --age-rating-json age.json --encryption-json enc.json --gate-json gate.json --submit-review --json

# Upload to Google Play Internal App Sharing, validate countryAvailability matrix & commit gated staged rollout
fastlane-rs release-android --package-name com.example.app --internal-sharing-artifact build/app-release.aab --track production --countries US,FR,DE,JP --user-fraction 0.1 --gate-json gate.json --json

# Decode Android `.aab` Protobuf `AndroidManifest.xml` & `BundleConfig.pb` + Play release preflight
fastlane-rs inspect-aab app/build/outputs/bundle/release/app-release.aab --min-target-sdk 34 --json

# Verify `.ipa` Mach-O `LC_UUID`s match `.dSYM.zip` DWARF binaries per architecture before uploading symbols
fastlane-rs verify-dsym --ipa build/MyApp.ipa --dsym build/MyApp.app.dSYM.zip --json

# Plan deterministic incremental `deliver` (iOS) or `supply` (Android) metadata & screenshot diff
fastlane-rs diff-metadata --platform ios --metadata fastlane/metadata --remote-json remote-snapshot.json --delete-stale --json

# Compute next SemVer from Conventional Commits, emit grouped Markdown changelog & GitHub/GitLab release payload
fastlane-rs release-notes --current-version 1.4.2 --from v1.4.2 --provider github --owner-repo acme/mobile-app --json

# Inspect compiled Android binary AXML (`AndroidManifest.xml` or `.apk`) & block `android:debuggable="true"`
fastlane-rs inspect-axml app/build/outputs/apk/release/app-release.apk --min-target-sdk 34 --json

# Deep offline iOS `.ipa` App Extension (`PlugIns/*.appex`) & ITMS submission preflight (ITMS-90473/90362/90347/90683)
fastlane-rs validate-ipa build/MyApp.ipa --require-export-compliance --json

# Import & deduplicate TestFlight beta testers from RFC 4180 CSV (dry-run or live App Store Connect sync)
fastlane-rs import-testers testers.csv --group "External QA" --dry-run --json
fastlane-rs import-testers testers.csv --bundle-id com.example.app --group "External QA" --key-file AuthKey.p8 --key-id KID123 --issuer-id <uuid>

# Emit deterministic Fastfile lane call-graph (Graphviz DOT or JSON with cycle & dead-lane detection)
fastlane-rs lanes --fastfile fastlane/Fastfile --graph --format dot
fastlane-rs lanes --fastfile fastlane/Fastfile --graph --json

# Unified code coverage gate (LCOV, Cobertura XML, JaCoCo XML) with Markdown PR table & CI annotations
fastlane-rs coverage build/lcov.info app/build/reports/jacoco.xml --min-coverage 85 --file-threshold "src/payments/*=95" --ignore "**/Generated/**" --markdown --annotations github

# Validate iOS AppIcon.appiconset & .entitlements vs .mobileprovision (offline ITMS-90046 / ITMS-90163 / ITMS-90717 preflight)
fastlane-rs validate-appicon ios/App/Assets.xcassets/AppIcon.appiconset --json
fastlane-rs validate-entitlements --entitlements ios/App/App.entitlements --profile certs/AppStore.mobileprovision --bundle-id com.example.app --json

# Analyze an existing Ruby Fastfile for compatibility % & scaffold a new fastlane-rs project
fastlane-rs migrate fastlane/Fastfile --json
fastlane-rs init --platform cross --app-id com.example.app --team-id TEAM123456

# Single-command CI preflight (`doctor`) with JSON or native GitHub Actions / GitLab CI annotations
fastlane-rs doctor --path . --cert certs/dist.cer --profile certs/AppStore.mobileprovision --entitlements ios/App/App.entitlements --app-icon ios/App/Assets.xcassets/AppIcon.appiconset --archive build/app-release.apk --annotations github
fastlane-rs doctor --path . --json

# Validate Apple PrivacyInfo.xcprivacy (standalone, .ipa, or .xcframework) & ExportOptions.plist
fastlane-rs privacy-manifest build/MyApp.ipa --require-app-manifest --json
fastlane-rs export-options fastlane/ExportOptions.plist --json

# Verify Android APK/AAB META-INF/MANIFEST.MF & META-INF/*.SF SHA-256 entry integrity
fastlane-rs verify-apk app/build/outputs/apk/release/app-release.apk --json

# List platforms, descriptions, and lanes
fastlane-rs lanes --fastfile fastlane/Fastfile

# Execute or dry-run a lane with dotenv flavor (`--env staging`) and inline ENV overrides
fastlane-rs ios beta --fastfile fastlane/Fastfile --dry-run --env staging --env CI=true --json

# Inspect or non-destructively mutate Xcode project.pbxproj (preserving UUID comments)
fastlane-rs pbxproj ios/App.xcodeproj --json
fastlane-rs pbxproj ios/App.xcodeproj --target MyApp --configuration Release --version minor --build-number increment --code-sign-style Manual --team-id TEAM123456

# Verify X.509 signing certificate against .mobileprovision before starting Xcode build
fastlane-rs verify-signing --cert dist.cer --profile AppStore.mobileprovision --bundle-id com.example.app --team-id TEAM123456 --aps-env production --json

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

# Validate iOS (`deliver`) and Android (`supply`) metadata + screenshots & generate XSS-safe HTML preview
fastlane-rs validate-metadata --platform ios --path fastlane/metadata
fastlane-rs preflight --platform ios --metadata fastlane/metadata --screenshots fastlane/screenshots --html-out build/preview.html --json

# Inspect binary mobile archives (`.ipa` with XML/bplist00 + Mach-O, `.aab` protobuf, `.apk` AXML)
fastlane-rs inspect build/MyApp.ipa --json
fastlane-rs inspect app/build/outputs/bundle/release/app-release.aab --json

# Parse `xcodebuild` or `gradle` build logs and emit JUnit XML
fastlane-rs parse-log --tool xcodebuild xcodebuild.log --junit build/junit.xml
fastlane-rs parse-log --tool gradle gradle.log --junit build/android-junit.xml --json
```

## Workspace Layout

```text
fastlane-rs/
├── crates/
│   ├── fastlane_rs-core/     # Pure Rust engine (#![forbid(unsafe_code)], zero unwrap/expect) + 139 unit & proptest suites
│   ├── fastlane_rs-cli/      # Single-binary CLI (`fastlane-rs`)
│   └── fastlane_rs-parity/   # Differential parity runner, live OpenSSL & stateful HTTP mock oracles, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # 316 DSL, iOS/Android l10n & printf crash auditor + XLIFF 1.2 exporter, Apple AASA v1/v2 & Android assetlinks.json deep-link verifier + route simulation, deep binary .ipa/.apk preflight, release-to-release diff-builds regression gate, ProGuard/R8 mapping & inline stack-trace retracer, OASIS SARIF 2.1.0 unified store-rejection auditor, binary CMS .mobileprovision signing-matrix, native PNG/JPEG App Store & Play screenshot preflight, staged release-train gate & signed audit trail, .xcarchive & .appex/AppClips/Watch/dSYM/PrivacyInfo, StoreKit 2 .storekit auditor, Play Feature Delivery multi-module .aab splits & size budgets, GitHub/GitLab/Bitrise ci-gen, E2E pre-upload & release-train readiness, App Store phased release & reviewSubmissions, Play internal sharing & country matrix, release gates, SwiftPM/CocoaPods/Gradle dependency auditor, CycloneDX 1.5 SBOM, Android AAB protobuf, Mach-O LC_UUID & dSYM, incremental deliver/supply diff sync, SemVer/changelog & GitHub/GitLab release, E2E governed & dual-store release, Android AXML, iOS PlugIns/.appex ITMS, TestFlight CSV sync, call-graph, coverage gate, AppIcon/entitlements, Play rollout/IAP, migrate/init, *file, doctor, PrivacyInfo, ExportOptions, APK MANIFEST.MF, pbxproj, X.509/signing, preflight/HTML, archive inspector, plist, gradle, ES256/RS256, OpenSSL match, mobileprovision, metadata, log, argv, dotenv, CI annotations & redaction fixtures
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
