# Deadbolt — V1 Release Verification & Maintenance-Only Playbook

## 1. Pre-Release Physical Device Verification Checklist
Run on one physical Android device (StrongBox/TEE + Gboard) and one physical iPhone (Face ID/Touch ID + Safari):
- [ ] **R8 Release APK Smoke Test:** Install `:androidApp:assembleRelease`, create vault, enable biometrics, create folder, attach binary file, add TOTP, export `.kdbx` via SAF, verify vault opens cleanly in **KeePassXC** (folders, TOTP, and attachment intact), re-save in KeePassXC, import & merge back into Deadbolt.
- [ ] **Zero-Network Verification:** Inspect installed APK permissions (`adb shell dumpsys package com.skal.deadbolt | grep permission`) — confirm ZERO `INTERNET` or `ACCESS_NETWORK_STATE`.
- [ ] **Screenshot & Recents Shield:** Attempt screenshot on Lock, Vault, Detail, Generator, Settings, AutofillAuth, and AutofillSave screens — Android blocks capture (`FLAG_SECURE`), iOS displays `PrivacyShieldView` in app switcher.
- [ ] **Android Autofill & Inline Chips:** Test login autofill + save flow in Chrome and a native app; confirm APK cert pinning triggers on native app save.
- [ ] **iOS AutoFill Extension RAM Budget:** Profile `DeadboltAutoFillExtension` in Xcode Instruments (Allocations) during Face ID unlock of a 32 MiB Argon2id vault — confirm peak RSS stays under **60 MiB**.
- [ ] **Accessibility & Foldables:** Verify `200%` system font scale, TalkBack / VoiceOver navigation (revealed passwords never read aloud unintentionally), and foldable/tablet 2-pane continuity across unfold/rotation.

## 2. Maintenance-Only Operating Playbook (Post-V1 Freeze)
Scope is frozen. Only the following routine maintenance tasks are performed going forward:
1. **Quarterly Dependency & CVE Review:** Update BouncyCastle (`bcprov-jdk18on`), vendored `phc-winner-argon2` / `Monocypher` (only if upstream security advisories appear), AndroidX Biometric/Autofill, and Kotlin/AGP/Compose Multiplatform patch releases.
2. **Annual OS SDK Bumps:** Bump Android `targetSdk` / `compileSdk` and Xcode iOS SDK; re-run physical device AutoFill + Biometric + SAF/DocumentPicker smoke checks.
3. **Permanent Regression Gates (Every Commit):**
   - Zero-network manifest gate (`verifyZeroInternetPermission`)
   - Static security invariants gate (`verifyStaticSecurityInvariants`)
   - All 5 module Android host + iOS simulator test suites
   - KeePassXC KDBX 4.1 bidirectional round-trip check on every crypto/vault touch

## 3. Automated Release Distribution (`.github/workflows/release.yml`)
- **Trigger:** Push a `v*` tag (e.g., `git tag -a v1.0.1 -m "Release v1.0.1" && git push origin v1.0.1`) or manually trigger `workflow_dispatch` with a tag input.
- **Required GitHub Repository Secrets:** `DEADBOLT_KEYSTORE_BASE64`, `DEADBOLT_KEYSTORE_PASSWORD`, `DEADBOLT_KEY_ALIAS`, `DEADBOLT_KEY_PASSWORD`. (Keystore files and passwords are never committed to Git; temporary runner keystore files are wiped in `if: always()`).
- **Published Artifacts:** `Deadbolt-<tag>.apk` (verified with `apksigner verify --print-certs`), `Deadbolt-<tag>.aab`, and `Deadbolt-<tag>-checksums.sha256` attached to the GitHub Release.
