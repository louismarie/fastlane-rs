# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `2/2` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_ios_beta_lane` | PASS | 34 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | PASS | 12 | steps=["gradle", "upload_to_play_store"] |
