# Deadbolt V1 — Final Pre-Release Security & Completeness Audit Handoff

**App:** Deadbolt (`com.skal.deadbolt`) — Strictly offline, zero-network Android & iOS password manager (Kotlin Multiplatform + Compose Multiplatform).
**Status:** Phases 1–7 of the Feature-Complete → Maintenance-Only roadmap have been implemented by Antigravity IDE and committed together for final pre-release review.
**Audit Rule:** Verify every claim directly against the actual source code (exact file paths, symbols, and line numbers). Never assume a feature is complete or secure because a comment, doc, or filename says so.

---

## 1. Non-Negotiable Permanent Invariants (Zero Tolerance)

1. **Zero Network — Absolute Ban:**
   - Merged `AndroidManifest.xml` (debug & release) MUST contain zero `android.permission.INTERNET` and zero `android.permission.ACCESS_NETWORK_STATE`; `tools:node="remove"` entries and `:androidApp:verifyZeroInternetPermission` MUST remain intact.
   - Zero networking/HTTP/analytics/telemetry imports or APIs (`java.net.HttpURLConnection`, `Socket`, `okhttp3`, `ktor`, `retrofit2`, `URLSession`, `NWConnection`) across Android, KMP, iOS main app, and iOS AutoFill extension.
2. **Cryptographic & Memory Hygiene:**
   - Vetted primitives only; OS CSPRNG only (zero `kotlin.random.Random` or `java.util.Random` in production code).
   - Zero plaintext secrets (master passwords, DEKs, KEKs, recovery keys, entry passwords, TOTP seeds, binary attachment bytes, CSV passwords, key-file hex) in immutable `String`, `StateFlow`, `toString()`, logs, exceptions, or Android `Intent` extras.
   - All `SecretBytes`, `SecretChars`, `Vault`, `ParsedCsvBatch`, `AutofillFillPayload`, and temporary byte/char buffers MUST be zero-filled (`close()` / `fill(0)`) on normal exit, error/exception paths, cancel, background, and lock.
3. **Platform Hardening & Atomic Storage:**
   - Crash-safe verified atomic writes (`*.tmp` → `fsync` → read-back byte & integrity verification → atomic rename/replace).
   - Android StrongBox/TEE (`BiometricPrompt.CryptoObject`) & iOS Secure Enclave (`.biometryCurrentSet`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, biometry-only `LAContext`, no device-passcode fallback).
   - `FLAG_SECURE` on EVERY Android Activity (`MainActivity`, `AutofillAuthActivity`, `AutofillSaveActivity`), Dialog (`SecureDialog`), and BottomSheet (`SecureModalBottomSheet`).
   - `android:allowBackup="false"`, strict `backup_rules.xml` & `data_extraction_rules.xml`; iOS `NSFileProtectionComplete` & `NSURLIsExcludedFromBackupKey = true`; iOS app-switcher `PrivacyShieldView` + `protectedDataWillBecomeUnavailableNotification`.
   - `autoLockController.withSystemDialogExemption` around all SAF / iOS Document Picker / Biometric flows.
4. **Strict KMP Module Boundaries & Toolchain Discipline:**
   - `:core:crypto` → zero internal dependencies.
   - `:core:vault`, `:core:generator`, `:core:platform` → depend ONLY on `:core:crypto` (strictly headless — ZERO Compose UI / Skiko dependencies).
   - `:shared` → depends on `:core:crypto`, `:core:vault`, `:core:generator`, `:core:platform`.
   - `:androidApp` → depends on `:shared` (+ `androidx.autofill`).
   - All custom Gradle tasks MUST remain compatible with `org.gradle.configuration-cache=true`.

---

## 2. Phase-by-Phase Audit & High-Risk Edge-Case Checklist

Review every phase below against actual implementation files and specifically inspect the listed **High-Risk Regression Traps**:

### Phase 1 — Core Security Fixes, KDBX 4.1 Interop & Live RFC 6238 TOTP
- **Expected Areas:**
  - `:core:crypto`: `DigestProvider` (`hmacSha1`, `hmacSha512`), `ZeroizingByteArrayOutputStream`, `Base32Codec`, `TotpGenerator` (RFC 6238 SHA-1/SHA-256/SHA-512, 6–8 digits, custom period).
  - `:core:vault`: `OtpAuthUriParser` (`otpauth://totp/...` + raw Base32 KeePassXC secrets), `VariantDictionary` full type preservation for `publicCustomDataValues`, `Vault.isGroupInRecycleBin()` & `collectRecycleBinGroupUuids()`, `VaultMutator.emptyRecycleBin()`, unknown KDBX header ID tolerance, `KDF_AES_UUID` user-facing error hint, zeroizing GZip buffers.
  - `:core:platform`: `AndroidDocumentBridge` zeroizing `readBoundedBytes`; fail-closed `IosPrivateStorage` (zero `/tmp` fallback).
  - `:shared`: Live TOTP code + countdown timer in `EntryDetailScreen`, ephemeral `copyEntryOtp`, nested Recycle Bin purge.
- **High-Risk Traps to Verify:**
  - Does `Base32Codec` / `OtpAuthUriParser` avoid allocating secret seeds in immutable `String`s?
  - Does `emptyRecycleBin()` purge nested folders inside Recycle Bin and record `DeletedObject` tombstones for both nested folders and entries?
  - Does `GzipCodec` wipe intermediate decompressed/compressed byte buffers in `finally`?

### Phase 2 — iOS Production Parity
- **Expected Areas:**
  - Native Swift crypto bridge (`CryptoKit` AES-GCM/ChaChaPoly/SHA/HMAC + vendored `phc-winner-argon2` for Argon2id/Argon2d + vendored `Monocypher` for RFC 8439 ChaCha20 & XChaCha20-Poly1305 & `crypto_wipe`) registered into `IosCryptoBridge`.
  - Native Secure Enclave biometric bridge (`IosBiometricBridge.swift`) + `UIDocumentPickerViewController` bridge (zero-before-unlink temp file cleanup) + `UIGraphicsPDFRenderer` Emergency Kit PDF bridge, wrapped in `withSystemDialogExemption`.
  - `PrivacyShieldView` + `protectedDataWillBecomeUnavailableNotification`, `NSFaceIDUsageDescription`, `Config.xcconfig`, and `IosCryptoBridgeSelfTest`.
- **High-Risk Traps to Verify:**
  - Are ANY `NotImplementedError` / stub fallbacks left in `core/crypto/src/iosMain` or `core/platform/src/iosMain`?
  - Does `LAContext` strictly enforce `.deviceOwnerAuthenticationWithBiometrics` (never `.deviceOwnerAuthentication` passcode fallback)?
  - Are temporary exported/imported files on iOS overwritten with zeros (`crypto_wipe` / zero write) before `FileManager.removeItem`?

### Phase 3 — Folders/Groups CRUD & Binary File Attachments
- **Expected Areas:**
  - `:core:vault`: Tree helpers in `VaultDomainModels.kt`; `VaultMutator` (`createGroup`, `renameGroup`, `moveGroup`, `deleteGroup`, `moveEntryToGroup`, `attachBinaryToEntry`, `removeAttachmentFromEntry`, `gcUnreferencedAttachments`).
  - `:core:platform`: `VaultDocumentBridge.importAttachment` & `exportAttachment` (Android SAF & iOS Document Picker).
  - `:shared`: `VaultGroupItem`, `AttachmentSummary`, `FolderManagementSheet`, `FolderPickerSheet`, `VaultHomeScreen` folder filter bar, `EntryDetailScreen` folder breadcrumb + Move to Folder + Attachments Card, `EntryEditorScreen` folder selector, `DeadboltIcons`.
- **High-Risk Traps to Verify:**
  - Does `moveGroup` reject moving a folder into itself or its own descendants (cycle prevention) and protect root & Recycle Bin?
  - Is attachment GC **history-safe** (never deletes a binary ref still referenced by any `entry.history` snapshot or another entry)?
  - Are `10 MiB`/file and `50 MiB`/vault attachment caps enforced?
  - Are raw attachment bytes completely absent from `StateFlow` / `VaultUiSummary` / `EntryDetailMetadata`?
  - Do ALL new dialogs/sheets use `SecureDialog` / `SecureModalBottomSheet`?

### Phase 4 — Offline Vault Health, `.keyx` Key-File Generator, KDF/Cipher Settings & CSV Migration
- **Expected Areas:**
  - `:core:vault`: `KeyFileGenerator` (KeePass XML v2.0 `.keyx` with 4-byte SHA-256 `Hash` attribute, zero-String), `CsvVaultImporter` (RFC 4180 streaming over wipeable `CharArray`s; KeePassXC/Bitwarden/1Password/Chrome/Generic).
  - `:shared`: `VaultHealthAuditor` (weak, reused via ephemeral CSPRNG-salted SHA-256, stale 365d+, expired, missing 2FA), `VaultSessionManager` KDF/cipher preservation on unlock (`codec.readWithMetadata`), `updateEncryptionOptions`, `benchmarkKdfMillis`, `VaultHealthScreen`, `EncryptionSettingsSheet`, `CsvImportPreviewSheet`.
- **High-Risk Traps to Verify:**
  - Does `VaultHealthAuditor` detect reused passwords WITHOUT allocating plaintext `String` keys, and does it wipe the ephemeral salt + digest buckets in `finally`?
  - Does `VaultSessionManager` preserve an existing vault's cipher & Argon2 parameters on unlock instead of silently overwriting them with default `KdbxWriteOptions`?
  - Is `pendingCsvBatch` closed and wiped on commit, cancel, error, and auto-lock, with zero CSV passwords in `StateFlow`?

### Phase 5 — Android `AutofillService`, Inline Suggestions & APK Cert Verification
- **Expected Areas:**
  - `:core:vault`: Headless cross-platform `AutofillMatcher` (exact host, multi-part eTLD+1, `AndroidAppBinding` SHA-256 cert pinning + tamper block, WebView spoof rejection).
  - `:core:platform`: `AndroidActivityHost` multi-activity stack + per-activity SAF launcher map.
  - `:shared`: `queryAutofillCandidates`, `readAutofillFillPayload`, `saveEntryFromAutofill`, `pinAndroidAppBinding`, `AutofillSettingsBridge`.
  - `:androidApp`: `DeadboltAutofillService`, `TrustedBrowsers`, `AndroidApkSignatureVerifier`, `AutofillStructureParser`, `AutofillSaveStore`, `AutofillAuthActivity`, `AutofillSaveActivity`, `AndroidManifest.xml`, `deadbolt_autofill_service.xml`, `autofill_suggestion_item.xml`.
- **High-Risk Traps to Verify:**
  - Does `onFillRequest` avoid preloading plaintext passwords into `FillResponse` datasets (requiring explicit tap)?
  - Are ALL `PendingIntent`s built with explicit component `Intent`s?
  - Does `onSaveRequest` use process-local `AutofillSaveStore` (zero plaintext passwords in `Intent` extras)?
  - Does launching and closing `AutofillAuthActivity` preserve `MainActivity`'s `AndroidActivityHost` reference and SAF launcher?
  - Are both `AutofillAuthActivity` and `AutofillSaveActivity` protected by `FLAG_SECURE`, `excludeFromRecents="true"`, and `exported="false"`?

### Phase 6 — iOS AutoFill Extension (`ASCredentialProviderViewController`) & App Group
- **Expected Areas:**
  - `:core:vault`: Exports static headless `DeadboltAutoFillCore.framework` (`api(:core:crypto)`) + `IosAutoFillVaultEngine` (with 48 MiB KDF RAM guardrail).
  - `:core:platform`: `IosPrivateStorage` App Group (`group.com.skal.deadbolt`) + crash-safe verified atomic migration from legacy Application Support.
  - `iosApp/`: Shared Keychain Access Group entitlements & `IosBiometricBridge.swift` update; `DeadboltAutoFillExtension` target (`Info.plist`, entitlements, `CredentialProviderViewController.swift`, `AutoFillExtensionView.swift`, `AutoFillExtensionCryptoBootstrap.swift`); `DeadboltQuickTypeSync.swift`.
- **High-Risk Traps to Verify:**
  - Does `DeadboltAutoFillCore.framework` stay 100% free of Compose/Skiko dependencies?
  - Does `provideCredentialWithoutUserInteraction` fail closed (`ASExtensionError.userInteractionRequired`) so silent fills never bypass Face ID / Touch ID?
  - Does `CredentialProviderViewController` wipe `IosAutoFillSession` and `IosAutoFillResolvedCredential` on completion, cancel, `deinit`, `willResignActive`, and `protectedDataWillBecomeUnavailable`?
  - Does `DeadboltQuickTypeSync` exclude passwords, TOTP seeds, and Recycle Bin entries?

### Phase 7 — Release Hardening, Static Security Gates, Accessibility QA & CI
- **Expected Areas:**
  - `androidApp/proguard-rules.pro` & `androidApp/build.gradle.kts` (`isMinifyEnabled = true`, `isShrinkResources = true`, `dependenciesInfo { includeInApk = false }`, env-var signing, `VerifyStaticSecurityInvariantsTask`).
  - Accessibility & `200%` font-scale fixes (`defaultMinSize` on search bar, `semantics { password() }` on rendered secrets, `heading()` on section headers).
  - `.github/workflows/deadbolt-ci.yml`, `Phase7SecurityInvariantsHostTest.kt`, and `RELEASE_VERIFICATION.md`.
- **High-Risk Traps to Verify:**
  - Is `-keep class org.bouncycastle.jcajce.provider.**` removed while all actually used `org.bouncycastle.crypto.*` classes + Autofill classes are kept?
  - Is `VerifyStaticSecurityInvariantsTask` strictly Gradle Configuration-Cache compatible?
  - Does `.github/workflows/deadbolt-ci.yml` verify zero Compose/Skiko symbols in `DeadboltAutoFillCore.framework` and build `:androidApp:assembleRelease`?

---

## 3. Required Automated Verification Commands

```bash
./gradlew :core:crypto:testAndroidHostTest \
          :core:vault:testAndroidHostTest \
          :core:generator:testAndroidHostTest \
          :core:platform:testAndroidHostTest \
          :shared:testAndroidHostTest \
          :androidApp:verifyZeroInternetPermission \
          :androidApp:assembleDebug \
          :androidApp:assembleRelease
```
