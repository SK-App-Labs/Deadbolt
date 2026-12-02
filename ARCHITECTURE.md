# Deadbolt Architecture & Security Constitution

This document defines the permanent architectural invariants and security guarantees for **Deadbolt** (`com.skal.deadbolt`). Every future module, dependency, cryptographic routine, and UI flow must comply with these rules.

---

## 1. App Identity & Threat Model
- **Product:** Deadbolt (`com.skal.deadbolt`) — a strictly offline, zero-network mobile password manager targeting **Android** and **iOS** via **Kotlin Multiplatform (KMP)** and **Compose Multiplatform**.
- **Privacy Posture:** Zero advertisements, zero analytics, zero crash telemetry, zero cloud accounts, and zero background network calls.
- **Primary Security Goal:** Protect vault confidentiality and integrity at rest and in memory even if the device file system is copied, backups are inspected, or a third-party dependency attempts to introduce network capabilities.

---

## 2. Strict Zero-Network Guarantee
- **Android Manifest Enforcement:**
  - The merged `AndroidManifest.xml` for every build variant (`debug` and `release`) MUST NOT contain `android.permission.INTERNET` or `android.permission.ACCESS_NETWORK_STATE`.
  - Both permissions are explicitly stripped via `tools:node="remove"` in `androidApp/src/main/AndroidManifest.xml`.
  - An automated Gradle verification gate (`:androidApp:verifyZeroInternetPermission`) parses the merged manifest XML for every Android variant and fails the build if either permission appears in `<uses-permission>` or `<uses-permission-sdk-23>`.
- **Dependency Hygiene:**
  - No module may depend on HTTP clients, socket libraries, WebView networking wrappers, analytics SDKs, or cloud sync SDKs (e.g., Ktor Client, OkHttp, Retrofit, Firebase, Crashlytics).
- **iOS / Non-Android Targets:**
  - Must ship with zero network client entitlements, zero `NSURLSession` / `Network.framework` usage, and zero embedded HTTP clients.

---

## 3. Cryptographic Core (`:core:crypto` & `:core:vault`)
- **No Custom Cryptography:** Use only vetted, audited cryptographic primitives and standard constructions. Never invent custom ciphers, KDFs, MACs, or PRNGs.
- **CSPRNG Only:** Never use `kotlin.random.Random` or `java.util.Random` for keys, salts, nonces, IVs, or password generation. Use platform CSPRNGs (`SecureRandom` on Android, `SecRandomCopyBytes` on iOS).
- **Envelope Encryption:**
  - Each vault is encrypted using a randomly generated **256-bit Data Encryption Key (DEK)**.
  - The DEK is wrapped by a **Key Encryption Key (KEK)** derived via **Argon2id** from the user's **Master Password** plus an optional **128-bit Secret Key**.
- **Argon2id Memory Budget:**
  - Default Argon2id memory parameter is tuned to **19–32 MiB** so that future iOS AutoFill Credential Provider extensions stay strictly within Apple's tight extension RAM ceiling while maintaining strong brute-force resistance.
- **Standard Vault Container Format (KDBX 4.1):**
  - Vault persistence uses the open **KDBX 4.1** standard.
  - Authenticated Encryption with Associated Data (**AEAD**): **AES-256-GCM** or **ChaCha20-Poly1305**, paired with **HMAC-SHA-256** header/block integrity verification.
- **Atomic Vault Writes Only:**
  - Vault saves MUST follow the atomic write protocol:
    1. Write complete encrypted payload to a sibling temporary file.
    2. Flush and `fsync` the file descriptor to stable storage.
    3. Re-read / verify header and integrity MAC of the written temporary file.
    4. Atomically rename (`rename` / `Files.move(..., ATOMIC_MOVE)`) over the target vault file.
  - Never truncate or overwrite an active vault file in place.

---

## 4. Hardware & Runtime Security (`:core:platform`, `:androidApp`, `iosApp`)

### Android
- **Hardware Key Protection:** Android Keystore backed by **StrongBox** (with TEE fallback where StrongBox hardware is unavailable).
- **Biometric Unlock:** `BiometricPrompt.CryptoObject` bound to a hardware-backed key configured with `setInvalidatedByBiometricEnrollment(true)` and per-use cryptographic authentication (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`).
- **Screen & Snapshot Protection:** `WindowManager.LayoutParams.FLAG_SECURE` MUST be enabled on every `Activity`, `Dialog`, and `BottomSheet` window to prevent screenshots, screen recordings, and Recents thumbnails.
- **Backup & Extraction Lockout:**
  - `android:allowBackup="false"` in `AndroidManifest.xml`.
  - Explicit exclusion of all domains (`root`, `file`, `database`, `sharedpref`, `external`) in both `res/xml/backup_rules.xml` (API 29–30) and `res/xml/data_extraction_rules.xml` (API 31+, covering both `<cloud-backup>` and `<device-transfer>`).
- **Clipboard Hygiene:** Secret copies MUST attach `ClipDescription.EXTRA_IS_SENSITIVE = true` and schedule an automatic clipboard wipe after **30 seconds**.
- **Auto-Lock & RAM Wipe:** Immediately lock the vault and wipe decrypted key/entry buffers from RAM on app backgrounding and screen-off events.

### iOS
- **Hardware Key Protection:** Apple **Secure Enclave** + Keychain items protected with `kSecAccessControlBiometryCurrentSet`.
- **Privacy Shield:** Apply a full-screen privacy blur/overlay on `sceneWillResignActive` to prevent decrypted content from appearing in the iOS app switcher snapshot.
- **Clipboard Hygiene:** Secret copies MUST use `UIPasteboard.general.setItems(..., options: [.localOnly: true, .expirationDate: ...])` so secrets never sync via Universal Clipboard and expire automatically.
- **Headless AutoFill Extension Readiness:** The future Swift `ASCredentialProviderViewController` extension links headless `:core:*` modules directly without pulling in Compose UI (`:shared`), preserving startup latency and staying within Apple's memory limit.

### Cross-Platform Memory Hygiene
- Never hold live decrypted secrets, master passphrases, DEKs, KEKs, or TOTP seeds in immutable `kotlin.String` objects (which linger on the heap until GC and cannot be zeroed).
- Store all sensitive material in mutable `ByteArray` / `CharArray` wrappers (e.g., `SensitiveBytes` / `SensitiveChars` implementing `AutoCloseable`) that explicitly zero-fill (`fill(0)`) immediately after use or on vault lock.
- Never log decrypted secrets, keys, salts, nonces, or vault payloads to `println`, Logcat, or `os_log`.

---

## 5. Backup, Sync & Conflict-Free Merge Architecture
- **Zero-Permission File Delegation:**
  - **Android:** Storage Access Framework (`ACTION_CREATE_DOCUMENT` / `ACTION_OPEN_DOCUMENT`) so users can store/sync encrypted `.kdbx` files via local storage, USB, Google Drive, or any SAF document provider without Deadbolt holding storage or network permissions.
  - **iOS:** `UIDocumentPickerViewController` (compatible with On My iPhone, iCloud Drive, and third-party File Providers).
- **Entry-Level Conflict-Free Merge Metadata:**
  - Every vault entry carries:
    - Stable **UUID**
    - UTC **`lastModified`** timestamp
    - Soft-delete **Recycle Bin tombstone** (so deletions propagate cleanly during merges instead of resurrecting deleted entries)
    - Per-entry **password history** (preventing silent data loss when two devices edit the same entry independently)
  - Importing an external vault performs deterministic entry-level diff-and-merge rather than blind whole-file overwrite.

---

## 6. UI/UX Standards (`:shared`)
- **Design System:** Material 3 Expressive configured with `MotionScheme.standard()` (calm, predictable utility motion — never bouncy or playful).
- **Adaptive Layouts:** Responsive multi-pane layouts powered by `material3-adaptive` (`WindowSizeClass`) for compact phones, foldables, and tablets.
- **Secret Readability & Ergonomics:**
  - Monospace typography with distinct character-class color coding (letters, digits, symbols) for passwords and secret keys.
  - Exposed one-tap copy actions with immediate tactile/visual confirmation and countdown wipe feedback.
  - Progressive disclosure for advanced cryptographic settings (Argon2id tuning, cipher selection, KDBX inspection) so defaults remain effortless while power users retain full auditability.

---

## 7. Multi-Module KMP Structure & Dependency Rules

This project uses **AGP 9 (`com.android.kotlin.multiplatform.library`)**, which separates the Android application shell (`:androidApp`) from the shared Compose Multiplatform UI module (`:shared`) and headless KMP `:core:*` modules.

```text
                ┌──────────────┐       ┌──────────────┐
                │  :androidApp │       │    iosApp    │
                │ (Android App)│       │  (Xcode App) │
                └──────┬───────┘       └──────┬───────┘
                       │                      │ embeds Shared.framework
                       └──────────┬───────────┘
                                  ▼
                             ┌─────────┐
                             │ :shared │  (Compose Multiplatform UI)
                             └────┬────┘
             ┌────────────┬───────┴───────┬────────────┐
             ▼            ▼               ▼            ▼
       ┌───────────┐ ┌──────────┐ ┌──────────────┐ ┌───────────────┐
       │:core:vault│ │:core:gen…│ │:core:platform│ │  :core:crypto │
       └─────┬─────┘ └────┬─────┘ └──────┬───────┘ └───────────────┘
             │            │              │                 ▲
             └────────────┴──────────────┴─────────────────┘
(Future iOS AutoFill Extension links headless :core:* modules directly without :shared.)
```

### Strictly Enforced Module Dependency Matrix

| Module | Namespace / ID | Allowed Internal Dependencies | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| `:core:crypto` | `com.skal.deadbolt.core.crypto` | None | All other internal modules, Compose UI, networking |
| `:core:vault` | `com.skal.deadbolt.core.vault` | `:core:crypto` ONLY | `:core:generator`, `:core:platform`, `:shared`, `:androidApp`, Compose UI, networking |
| `:core:generator` | `com.skal.deadbolt.core.generator` | `:core:crypto` ONLY | `:core:vault`, `:core:platform`, `:shared`, `:androidApp`, Compose UI, networking |
| `:core:platform` | `com.skal.deadbolt.core.platform` | `:core:crypto` ONLY | `:core:vault`, `:core:generator`, `:shared`, `:androidApp`, Compose UI, networking |
| `:shared` | `com.skal.deadbolt.shared` | `:core:crypto`, `:core:vault`, `:core:generator`, `:core:platform` | `:androidApp`, networking |
| `:androidApp` | `com.skal.deadbolt` | `:shared` | Networking |

### Headless Core Invariant
No `:core:*` module may apply Compose plugins (`org.jetbrains.compose`, `org.jetbrains.kotlin.plugin.compose`) or depend on Compose UI or `:shared`. This guarantees fast JVM/Native unit testing and enables linking `:core:*` inside memory-constrained iOS App Extensions.
