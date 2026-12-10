# Changelog

All notable changes to **Deadbolt** (`com.skal.deadbolt`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-10

Patch release (`versionCode = 2`, `versionName = "1.0.1"`) adding in-app GPL-3.0 licensing & copyright attribution and updated project documentation.

### Added
- **In-App License & Copyright Notice:** Added **License & Copyright** (`Copyright (C) 2026 Sivasubramanian Kubendiran (SKAL Studios)`, `GPL-3.0-or-later`, warranty disclaimer) inside the Settings **About & Security Verification** sheet.
- **Source & Documentation Updates:** Added `SPDX-License-Identifier: GPL-3.0-or-later` copyright headers across module contracts and Android/iOS entrypoints, and updated `ARCHITECTURE.md`, `README.md`, `SECURITY.md`, and `RELEASE_VERIFICATION.md` to reflect the V1 architecture and release pipeline.

## [1.0.0] - 2026-12-10

First V1 public release for Android (`versionCode = 1`, `versionName = "1.0.0"`) and feature-complete release-hardened codebase for Android & iOS.

### Added
- **KDBX 4.1 Interop & Live RFC 6238 TOTP (Phase 1):** Added HMAC-SHA-1/SHA-512 digest support, `ZeroizingByteArrayOutputStream`, zero-String `Base32Codec`, `TotpGenerator`, `OtpAuthUriParser` (including KeePassXC `TOTP Seed` and KeePass 2.x `TimeOtp-*` fields), `VariantDictionary` type preservation, nested Recycle Bin purge with `DeletedObject` tombstones, live TOTP countdown UI, and ephemeral OTP copy.
- **iOS Production Parity (Phase 2):** Replaced platform stubs with CryptoKit + vendored `phc-winner-argon2` + vendored `Monocypher` bridges (`IosCryptoBridges.swift`), Secure Enclave ECIES biometric wrapping (`IosSecureEnclaveBiometricBridge.swift`), `UIDocumentPickerViewController` import/export (`IosDocumentPickerBridge.swift`), `UIGraphicsPDFRenderer` Emergency Kit PDF export (`IosEmergencyKitPdfBridge.swift`), `PrivacyShieldView`, and `IosCryptoBridgeSelfTest`.
- **Vault Organization & Binary Attachments (Phase 3):** Added hierarchical folder/group CRUD (`FolderManagementSheet`, `FolderPickerSheet`, cycle-safe `moveGroup`, folder filter bar) and history-safe encrypted binary attachments (10 MiB/file, 50 MiB/vault caps) with SAF & iOS Document Picker import/export.
- **Offline Health Audit, `.keyx` Generator, KDF Tuning & CSV Migration (Phase 4):** Added 100% offline `VaultHealthAuditor` (CSPRNG-salted SHA-256 duplicate detection, weak/stale/expired/missing-2FA checks), KeePass XML v2.0 `KeyFileGenerator`, streaming zero-String `CsvVaultImporter` (KeePassXC/Bitwarden/1Password/Chrome/Generic), KDF/cipher preservation across unlocks, and in-app KDF benchmarking.
- **Android `AutofillService`, Inline Suggestions & APK Cert Pinning (Phase 5):** Added `DeadboltAutofillService`, Gboard inline suggestion support (`androidx.autofill`), process-local CSPRNG-tokenized `AutofillSaveStore`, `AutofillAuthActivity` & `AutofillSaveActivity` (`FLAG_SECURE`), `AndroidApkSignatureVerifier`, `TrustedBrowsers` WebView spoof protection, and `AutofillMatcher` SHA-256 app certificate pinning.
- **iOS AutoFill Extension & App Group (Phase 6):** Exported headless static `DeadboltAutoFillCore.framework` (`IosAutoFillVaultEngine` with 48 MiB KDF RAM guardrail), migrated `IosPrivateStorage` to App Group `group.com.skal.deadbolt`, added shared Keychain Access Group support, implemented `DeadboltAutoFillExtension` (`CredentialProviderViewController`), and wired QuickType sync (`DeadboltQuickTypeSync.swift`).
- **Release Hardening, Static Security Gates & CI/CD (Phase 7):** Configured R8 full-mode shrinking (`isMinifyEnabled = true`, `isShrinkResources = true`) keeping only lightweight `org.bouncycastle.crypto.*` classes, F-Droid-ready packaging (`dependenciesInfo` disabled), env-var release signing, Configuration-Cache-safe `verifyStaticSecurityInvariants` Gradle gate, accessibility & 200% font-scale semantics, GitHub Actions CI (`deadbolt-ci.yml`), automated signed APK/AAB + SHA-256 GitHub Release workflow (`release.yml`), GPL-3.0 `LICENSE`, `SECURITY.md`, `RELEASE_VERIFICATION.md`, and `V1_AUDIT_HANDOFF.md`.
- **iOS Xcode & Simulator CI Compatibility:** Fixed `XCConfigurationList` object types in `iosApp.xcodeproj/project.pbxproj`, resolved `SwiftCryptoDelegate.xorChaCha20` selector ambiguity, added iOS 16 `ASPasswordCredentialIdentity` availability guards in `CredentialProviderViewController.swift`, and moved `KdbxCodec`-dependent vault tests to `androidHostTest`.

### Security
- Enforced fail-closed Android APK certificate pinning across `queryAutofillCandidates`, `readAutofillFillPayload`, `pinAndroidAppBinding`, and `AutofillScreens` (blocking mismatched apps from `allActiveEntries`, payload reads, and pin overwrites).
- Added `DeadboltSecureFileWiper` zero-overwrite-before-unlink and `NSFileProtectionComplete` to iOS temporary export/PDF staging, eliminating Copy-on-Write secret retention during PDF wipe.
- Hardened iOS AutoFill Extension against stale unlock/close races via monotonic `sessionGeneration` tokens and runtime Keychain `AppIdentifierPrefix` resolution.
- Added outer `finally` secret buffer wipes across `OtpAuthUriParser` invalid parameter paths, `VaultSessionManager.pickCsvForImportViaSaf` cancellation paths, and `AutofillSaveStore` scheduled TTL expiry / `DeadboltAutofillService.onDestroy`.

## [1.0.0-beta.1] - 2026-12-05

First public Android beta release (`versionCode = 1`).

### Added
- **Zero-Network Vault Architecture:** Strictly offline password manager with `INTERNET` and `ACCESS_NETWORK_STATE` stripped from the merged Android manifest and enforced via `:androidApp:verifyZeroInternetPermission`.
- **Standard KDBX 4.1 Container & KeePass Interoperability:** Argon2id KDF (bounded parameters), ChaCha20 / AES-256-CBC + HMAC-SHA256 authenticated encryption, and ChaCha20 inner-stream protection compatible with KeePassXC and KeePassDX.
- **Multi-Factor Vault Credentials:** Support for Master Password, optional 128-bit Secret Key (`DB1-...`), XML/binary Key Files, and atomic master credential rotation.
- **Hardware-Backed Biometric Unlock:** Android StrongBox / TEE Keystore wrapping via `BiometricPrompt` (`CryptoObject`) with staged key rotation and automatic invalidation on biometric enrollment changes.
- **Runtime & Memory Hardening:** Mutable zero-filled `SecretChars` / `SecretBytes` buffers, `FLAG_SECURE` across activities/dialogs/bottom sheets, `android:allowBackup="false"`, atomic temp-write + `fsync` + verify + rename persistence, background/screen-off/idle auto-lock, and 30-second auto-clearing sensitive clipboard.
- **Material 3 Adaptive Vault UI:** Create, unlock, search, filter, view, edit, soft-delete (Recycle Bin), and restore entry password history, with TOTP URI support and custom protected fields.
- **Cryptographic Password & Passphrase Generator:** CSPRNG-backed random passwords and EFF diceware passphrases with strength/entropy analysis and encrypted KDBX-stored generator history.
- **SAF Backup & Conflict-Free Merge:** Encrypted `.kdbx` export and import via Storage Access Framework with visual diff review and entry-level conflict resolution.
- **Emergency Kit PDF Export:** Offline PDF export containing vault KDF parameters and optional 128-bit Secret Key.
- **Release Packaging & Branding:** v3 Smoothed Split-Spine `"D"` adaptive launcher icon, Android 12+ splash screen (`Theme.Deadbolt.Splash`), R8 minification, and resource shrinking (`targetSdk = 37`).
