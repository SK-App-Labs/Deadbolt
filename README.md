<p align="center">
  <img src="design/deadbolt_icon_ios_1024.svg" width="96" height="96" alt="Deadbolt emblem" />
</p>

<h1 align="center">Deadbolt</h1>

<p align="center">
  <strong>Strictly offline, zero-network Android &amp; iOS password manager built with Kotlin Multiplatform and Compose Multiplatform.</strong>
</p>

<p align="center">
  <a href="https://github.com/SK-App-Labs/Deadbolt/actions/workflows/deadbolt-ci.yml">
    <img src="https://github.com/SK-App-Labs/Deadbolt/actions/workflows/deadbolt-ci.yml/badge.svg" alt="Deadbolt CI & Security Gates" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Android%2010%2B%20%7C%20iOS%2016%2B-0E141B?style=flat" alt="Platform Android 10+ | iOS 16+" />
  <img src="https://img.shields.io/badge/Format-KDBX%204.1%20(KeePassXC)-2E7D32?style=flat" alt="Format KDBX 4.1" />
  <img src="https://img.shields.io/badge/Network-Zero%20Permissions-1565C0?style=flat" alt="Zero Network Permissions" />
  <a href="https://github.com/SK-App-Labs/Deadbolt/releases">
    <img src="https://img.shields.io/github/v/release/SK-App-Labs/Deadbolt?label=Release&color=2E7D32&style=flat" alt="GitHub Release" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg?style=flat" alt="License: GPL-3.0" />
  </a>
</p>

---

Deadbolt (`com.skal.deadbolt`) is a zero-account, zero-telemetry, zero-network password manager. Your encrypted vault lives locally in standard **KDBX 4.1** format — interoperable with desktop clients like KeePassXC — and never touches a Deadbolt server, analytics SDK, or background socket.

> **Status:** V1.0.0 feature-complete and release-hardened (Phases 1–7 + pre-release P0/P1 security audit).

---

## Download

- **Android APK (Direct Install):** Download `Deadbolt-v1.0.1.apk` (and optionally `Deadbolt-v1.0.1.aab` + `Deadbolt-v1.0.1-checksums.sha256`) from [GitHub Releases](https://github.com/SK-App-Labs/Deadbolt/releases).
- **Verify integrity** before installing:
  ```bash
  sha256sum -c Deadbolt-v1.0.1-checksums.sha256
  ```

---

## Core Security Guarantees

- **Zero Network — Absolute Ban:** `androidApp` explicitly removes `INTERNET` and `ACCESS_NETWORK_STATE` via `tools:node="remove"` in [`AndroidManifest.xml`](androidApp/src/main/AndroidManifest.xml). Every build and CI run enforces `:androidApp:verifyZeroInternetPermission` and `:androidApp:verifyStaticSecurityInvariants` (banning `java.net.*`, `okhttp3`, `ktor-client`, `retrofit2`, `URLSession`, `NWConnection`, and `CFStreamCreatePairWithSocket`).
- **Vetted Cryptography & CSPRNG Only:** Uses Argon2id / Argon2d key derivation, **ChaCha20** or **AES-256-CBC** outer encryption with **HMAC-SHA-256** integrity verification, and ChaCha20 inner-stream secret protection. Random keys, salts, nonces, passwords, and passphrases are generated strictly via `SecureRandom` (Android) and `SecRandomCopyBytes` (iOS) — never `kotlin.random.Random` or `java.util.Random`.
- **Memory Hygiene:** Sensitive values (master passphrases, composite keys, entry passwords, TOTP seeds, binary attachments, CSV import rows) are held in mutable zeroizable [`SecretChars`](core/crypto/src/commonMain/kotlin/com/skal/deadbolt/core/crypto/memory/SecretChars.kt) / [`SecretBytes`](core/crypto/src/commonMain/kotlin/com/skal/deadbolt/core/crypto/memory/SecretBytes.kt) wrappers and explicitly zero-filled (`fill(0)` / `crypto_wipe`) on close, error, cancellation, backgrounding, or lock. No secret material is ever placed in `StateFlow`, `toString()`, logs, or Android `Intent` extras.
- **Hardware-Backed Biometrics:**
  - **Android:** `BiometricPrompt.CryptoObject` backed by StrongBox / TEE Keystore (`AUTH_BIOMETRIC_STRONG`, invalidated on biometric re-enrollment).
  - **iOS:** Secure Enclave P-256 ECIES wrapping (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet`, biometry-only `LAContext` with passcode fallback disabled, shared Keychain Access Group).
- **Verified Atomic Persistence:** Every vault save writes to a sibling temporary file, calls `fsync`, reads back and verifies header/MAC integrity, and performs an atomic rename — never truncating an active vault in place.
- **Surface & OS Backup Lockout:** `FLAG_SECURE` is enforced on every Android `Activity`, `Dialog`, and `ModalBottomSheet`; `android:allowBackup="false"` and strict backup/extraction exclusion rules are enabled; iOS enforces `NSFileProtectionComplete`, `NSURLIsExcludedFromBackupKey = true`, and a full-screen `PrivacyShieldView` in the app switcher.
- **30-Second Auto-Wiping Clipboard:** Sensitive copies tag `ClipDescription.EXTRA_IS_SENSITIVE = true` on Android and `[.localOnly: true, .expirationDate: ...]` on iOS, clearing automatically after 30 seconds.

---

## Features

| Area | Capabilities |
| :--- | :--- |
| **Vault & KDBX 4.1 Interop** | Full KDBX 4.1 read/write, KeePassXC interoperability, Master Password + optional 128-bit Secret Key (`DB1-...`) + XML/binary Key Files, atomic credential rotation, password history, custom protected fields, and nested Recycle Bin with `DeletedObject` tombstones. |
| **Folders & Attachments** | Hierarchical folder/group CRUD (`create`, `rename`, `move` with cycle protection, `delete`), folder filter bar, and history-safe encrypted binary attachments (10 MiB/file, 50 MiB/vault cap) imported/exported via SAF & iOS Document Picker. |
| **Live TOTP (RFC 6238)** | Parses `otpauth://totp/...` URIs, raw Base32 seeds, KeePassXC (`TOTP Seed` / `TOTP Settings`), and KeePass 2.x (`TimeOtp-*`) fields; supports SHA-1/SHA-256/SHA-512, 6–8 digits, custom periods, live countdown timer, and one-tap ephemeral copy. |
| **Generator & Health Audit** | CSPRNG password & EFF diceware passphrase generator with strength/entropy scoring and encrypted KDBX generator history; 100% offline **Vault Health Audit** detecting weak, reused (via ephemeral CSPRNG-salted SHA-256), stale (365d+), expired, and 2FA-missing entries. |
| **Offline Migration & KDF Tuning** | Streaming zero-String RFC 4180 CSV importer (KeePassXC, Bitwarden, 1Password, Chrome/Edge, Generic), KeePass XML v2.0 `.keyx` key-file generator, and configurable Argon2id/Argon2d + cipher/compression settings with in-app benchmarking. |
| **Android Autofill** | System `AutofillService` + Gboard inline suggestion chips (`androidx.autofill`), explicit-tap `AutofillAuthActivity` / `AutofillSaveActivity` (`FLAG_SECURE`), process-local CSPRNG-tokenized `AutofillSaveStore`, WebView spoof rejection, and **APK SHA-256 certificate pinning** with tamper blocking. |
| **iOS AutoFill Extension** | Headless `DeadboltAutoFillCore.framework` powering `ASCredentialProviderViewController` (`DeadboltAutoFillExtension`), shared App Group (`group.com.skal.deadbolt`) + Keychain Access Group, Face ID / Touch ID unlock, 48 MiB KDF guardrail, and QuickType suggestion sync (`ASCredentialIdentityStore`). |
| **Backup, Merge & Recovery** | Zero-permission export/import via Android SAF & iOS Files, deterministic 3-way conflict-free merge with visual diff review, and offline printable **Emergency Kit PDF** (Master Password hand-write grid — never stored digitally in the PDF). |
| **Adaptive Material 3 UI** | Responsive phone/tablet/foldable multi-pane layouts, color-coded monospace secrets, semantic accessibility (`password()`, `heading()`), and 200% font-scale support. |

---

## Cryptography & Hardening Matrix

| Component | Android | iOS |
| :--- | :--- | :--- |
| **KDF** | Argon2id / Argon2d (BouncyCastle lightweight `org.bouncycastle.crypto.*`) | Argon2id / Argon2d (vendored C `phc-winner-argon2`) |
| **Ciphers & Integrity** | ChaCha20, AES-256-CBC, HMAC-SHA-256, AES-256-GCM (JCE + BouncyCastle lightweight) | CryptoKit (AES-GCM, ChaChaPoly, SHA/HMAC) + vendored `Monocypher` (RFC 8439 ChaCha20, XChaCha20-Poly1305, `crypto_wipe`) |
| **CSPRNG** | `java.security.SecureRandom` | `SecRandomCopyBytes` |
| **Hardware Keystore** | StrongBox / TEE `BiometricPrompt.CryptoObject` | Secure Enclave P-256 ECIES + `LAContext` |
| **Surface Shield** | `WindowManager.LayoutParams.FLAG_SECURE` | `PrivacyShieldView` + `protectedDataWillBecomeUnavailableNotification` |
| **Temp File Hygiene** | Bounded streams + zero-filled buffers | `DeadboltSecureFileWiper` (`O_RDWR \| O_NOFOLLOW` zero-overwrite + `fsync` + `ftruncate` before unlink) + `NSFileProtectionComplete` |

---

## Module Architecture

```text
                ┌──────────────────┐       ┌───────────────────────────┐
                │   :androidApp    │       │          iosApp           │
                │  (App & Autofill │       │  (SwiftUI App & AutoFill  │
                │     Service)     │       │    Credential Extension)  │
                └────────┬─────────┘       └───────┬─────────────┬─────┘
                         │                         │             │
                         │ embeds Compose UI       │ embeds      │ links headless
                         ▼                         ▼             │ DeadboltAutoFillCore
                ┌────────────────────────────────────┐           │
                │              :shared               │           │
                │   (VaultSessionManager, DI, M3 UI) │           │
                └────────┬───────────────────────────┘           │
         ┌───────────────┼───────────────┬───────────────┐       │
         ▼               ▼               ▼               ▼       ▼
   ┌───────────┐  ┌──────────────┐ ┌───────────┐  ┌──────────────┐
   │:core:vault│  │:core:platform│ │:core:gen… │  │ :core:crypto │
   └─────┬─────┘  └──────┬───────┘ └─────┬─────┘  └──────────────┘
         │               │               │               ▲
         └───────────────┴───────────────┴───────────────┘
```

- **`:core:crypto`** — Zero internal dependencies. Memory-safe `SecretBytes`/`SecretChars`, `ZeroizingByteArrayOutputStream`, Argon2, AEAD ciphers, HKDF/HMAC, Base32 & RFC 6238 TOTP, CSPRNG.
- **`:core:vault`** — Depends only on `:core:crypto` (strictly headless). KDBX 4.1 codec, XML mapper, `.keyx` generator/parser, folder & attachment mutations, 3-way merge, streaming CSV importer, Autofill domain/APK matcher, and `DeadboltAutoFillCore.framework` for iOS AutoFill.
- **`:core:generator`** — Depends only on `:core:crypto` (strictly headless). CSPRNG passwords, EFF diceware passphrases, and strength/entropy evaluator.
- **`:core:platform`** — Depends only on `:core:crypto` (strictly headless). Atomic file store, StrongBox/Secure Enclave biometric wrappers, `AutoLockController`, sensitive clipboard, SAF / iOS Document Picker bridges, Emergency Kit PDF exporters.
- **`:shared`** — `VaultSessionManager`, `VaultHealthAuditor`, `DeadboltAppContainer`, and Compose Multiplatform Material 3 adaptive UI.
- **`:androidApp`** — `MainActivity`, `DeadboltAutofillService`, `AutofillAuthActivity`, `AutofillSaveActivity`, `AndroidApkSignatureVerifier`, R8 full-mode release config, and static security Gradle gates.
- **`iosApp/`** — SwiftUI host app, CryptoKit / Argon2 / Monocypher bridges, Secure Enclave & Document Picker bridges, QuickType sync, and `DeadboltAutoFillExtension`.

---

## Building, Testing & Security Verification

### Android Host Tests, Security Gates & R8 Release Build

Run the full verification suite (matches CI):

```bash
./gradlew :core:crypto:testAndroidHostTest \
          :core:vault:testAndroidHostTest \
          :core:generator:testAndroidHostTest \
          :core:platform:testAndroidHostTest \
          :shared:testAndroidHostTest \
          :androidApp:testDebugUnitTest \
          :androidApp:verifyZeroInternetPermission \
          :androidApp:verifyStaticSecurityInvariants \
          :androidApp:assembleDebug \
          :androidApp:assembleRelease
```

- **Reproducible / F-Droid-Ready Release Packaging:** `androidApp` disables Play dependency metadata (`dependenciesInfo { includeInApk = false; includeInBundle = false }`), enables R8 full-mode shrinking (`isMinifyEnabled = true`, `isShrinkResources = true`), strips `Log.v/d/i`, and keeps only the audited `org.bouncycastle.crypto.*` classes.
- **Release Signing (Environment Variables Only — Fork-Friendly):** Never commit keystores or passwords. Without `DEADBOLT_KEYSTORE_PATH` set, `:androidApp:assembleRelease` builds an unsigned APK. To sign locally (including on forks, using your own keystore), set:
  ```bash
  export DEADBOLT_KEYSTORE_PATH=/path/to/release.keystore
  export DEADBOLT_KEYSTORE_PASSWORD=...
  export DEADBOLT_KEY_ALIAS=...
  export DEADBOLT_KEY_PASSWORD=...
  ./gradlew :androidApp:assembleRelease
  ```
- **Automated GitHub Releases ([`release.yml`](.github/workflows/release.yml)):** Pushing a `v*` tag (e.g., `git tag v1.0.0 && git push origin v1.0.0`) or dispatching the workflow runs all tests and static security gates, builds and verifies the signed APK/AAB using repository secrets (`DEADBOLT_KEYSTORE_BASE64`, `DEADBOLT_KEYSTORE_PASSWORD`, `DEADBOLT_KEY_ALIAS`, `DEADBOLT_KEY_PASSWORD`), generates SHA-256 checksums, and attaches `Deadbolt-<tag>.apk`, `Deadbolt-<tag>.aab`, and `Deadbolt-<tag>-checksums.sha256` to the GitHub Release. Fork maintainers can publish signed releases from their own fork simply by adding those four secrets in their fork's repository settings.

### iOS Simulator Tests, Headless Framework Check & Xcode Build (macOS)

```bash
./gradlew :core:crypto:iosSimulatorArm64Test \
          :core:vault:iosSimulatorArm64Test \
          :core:generator:iosSimulatorArm64Test \
          :core:platform:iosSimulatorArm64Test \
          :shared:iosSimulatorArm64Test \
          :core:vault:linkReleaseFrameworkIosSimulatorArm64

# Verify the AutoFill Extension framework is 100% headless (zero Compose/Skiko symbols)
nm -gU core/vault/build/bin/iosSimulatorArm64/releaseFramework/DeadboltAutoFillCore.framework/DeadboltAutoFillCore \
  | grep -iE "Skia|Skiko|androidx_compose" && exit 1 || echo "PASSED: headless"

xcodebuild \
  -project iosApp/iosApp.xcodeproj \
  -scheme iosApp \
  -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO \
  build
```

---

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Permanent architectural invariants, threat model, and module rules
- [SECURITY.md](./SECURITY.md) — Security policy, automated verification gates, and vulnerability reporting
- [CHANGELOG.md](./CHANGELOG.md) — Release history and V1.0.0 changelog
- [RELEASE_VERIFICATION.md](./RELEASE_VERIFICATION.md) — Pre-release physical device QA checklist & post-V1 maintenance playbook
- [V1_AUDIT_HANDOFF.md](./V1_AUDIT_HANDOFF.md) — V1 pre-release security & completeness audit checklist
- [AGENTS.md](./AGENTS.md) — Mandatory workspace rules for automated coding agents
- [LICENSE](./LICENSE) — GNU General Public License v3.0

---

## License

Copyright (C) 2026 Sivasubramanian Kubendiran (SKAL Studios)

Deadbolt is licensed under the [GNU General Public License v3.0](./LICENSE) (`GPL-3.0-or-later`).
