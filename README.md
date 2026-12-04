# Deadbolt (`com.skal.deadbolt`)

Deadbolt is a strictly offline, zero-network **Kotlin Multiplatform + Compose Multiplatform** password manager targeting Android and iOS.

## Core Security Guarantees

- **Zero Network Permissions:** `androidApp` explicitly strips `INTERNET` and `ACCESS_NETWORK_STATE` (`tools:node="remove"`), enforced by `:androidApp:verifyZeroInternetPermission`.
- **Standard KDBX 4.1 Vaults:** Uses Argon2id KDF (bounded parameters), ChaCha20 / AES-256-CBC + HMAC-SHA256 authenticated encryption, and ChaCha20 inner-stream protection for secrets and generator history.
- **Hardware-Backed Biometrics:** Wraps the vault DEK in Android StrongBox / TEE Keystore (`BiometricPrompt` CryptoObject) or iOS Secure Enclave / Keychain (`LAContext`), using staged key rotation on re-enrollment.
- **Strict Memory & Surface Hygiene:** Plaintext secrets stay in mutable, zeroized `SecretChars`/`SecretBytes` buffers; `FLAG_SECURE` protects screens, dialogs, and modal bottom sheets; OS backups are disabled (`android:allowBackup="false"`).
- **Atomic Verified Persistence:** Every vault save writes to a temporary file, flushes (`fsync`), verifies byte integrity and KDBX header structure before atomic rename.

## Module Architecture

- `:core:crypto` — Memory-safe secret buffers, Argon2id, AEAD ciphers, HKDF/HMAC, CSPRNG.
- `:core:vault` — KDBX 4.1 codec, strict XML codec, composite keys/key files, vault mutations, deterministic 3-way merge.
- `:core:generator` — CSPRNG password & EFF diceware passphrase generator and strength/entropy evaluator.
- `:core:platform` — Private atomic storage, hardware biometric wrapper, `AutoLockController`, clipboard auto-clear, SAF/document bridges, Emergency Kit PDF writer.
- `:shared` — `VaultSessionManager`, DI container, and Compose Multiplatform Material 3 UI.
- `:androidApp` — Thin Android shell (`MainActivity`) and zero-network manifest verification.
- `iosApp/` — Thin Xcode / SwiftUI host wrapping `MainViewController`.

See [ARCHITECTURE.md](./ARCHITECTURE.md) and [AGENTS.md](./AGENTS.md) for full architecture and security rules.

## Verification Commands

```bash
./gradlew :core:crypto:testAndroidHostTest \
          :core:vault:testAndroidHostTest \
          :core:generator:testAndroidHostTest \
          :core:platform:testAndroidHostTest \
          :shared:testAndroidHostTest \
          :androidApp:verifyZeroInternetPermission \
          :androidApp:assembleDebug
```
