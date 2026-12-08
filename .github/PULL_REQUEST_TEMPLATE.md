## Summary

<!-- Briefly describe what this PR changes and why. -->

## Security & Architecture Checklist

Before requesting review, confirm every applicable invariant from [AGENTS.md](../AGENTS.md) and [ARCHITECTURE.md](../ARCHITECTURE.md):

- [ ] **Zero Network:** No `INTERNET` / `ACCESS_NETWORK_STATE` permissions, no HTTP/socket/analytics dependencies, and `tools:node="remove"` entries remain intact.
- [ ] **Crypto & CSPRNG:** No custom cryptography; no `kotlin.random.Random` or `java.util.Random` in production code.
- [ ] **Memory & Logging Hygiene:** No plaintext secrets in `String`, `StateFlow`, `toString()`, logs, or `Intent` extras; all `SecretBytes` / `SecretChars` / `Vault` buffers wiped on exit, error, and cancellation.
- [ ] **Platform Hardening:** `FLAG_SECURE` preserved on all Android Activities/Dialogs/BottomSheets; atomic write protocol preserved; iOS temp files wiped via `DeadboltSecureFileWiper`.
- [ ] **Module Boundaries:** `:core:*` modules remain strictly headless (zero Compose UI / Skiko dependencies).

## Verification

- [ ] `./gradlew :core:crypto:testAndroidHostTest :core:vault:testAndroidHostTest :core:generator:testAndroidHostTest :core:platform:testAndroidHostTest :shared:testAndroidHostTest :androidApp:testDebugUnitTest :androidApp:verifyZeroInternetPermission :androidApp:verifyStaticSecurityInvariants :androidApp:assembleDebug :androidApp:assembleRelease` passes.
- [ ] (If touching iOS / `:core:*`) `iosSimulatorArm64Test`, headless `DeadboltAutoFillCore` symbol check, and `xcodebuild` pass on macOS.
