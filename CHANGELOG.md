# Changelog

All notable changes to **Deadbolt** (`com.skal.deadbolt`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-beta.1] - 2026-12-05

First public Android beta release (`versionCode = 1`).

### Added
- **Zero-Network Vault Architecture:** Strictly offline password manager with `INTERNET` and `ACCESS_NETWORK_STATE` stripped from the merged Android manifest and enforced via `:androidApp:verifyZeroInternetPermission`.
- **Standard KDBX 4.1 Container & KeePass Interoperability:** Argon2id KDF (bounded parameters), ChaCha20 / AES-256-CBC + HMAC-SHA256 encryption, and ChaCha20 inner-stream protection compatible with KeePassXC and KeePassDX.
- **Multi-Factor Vault Credentials:** Support for Master Password, optional 128-bit Secret Key (`DB1-...`), XML/binary Key Files, and atomic master credential rotation.
- **Hardware-Backed Biometric Unlock:** Android StrongBox / TEE Keystore wrapping via `BiometricPrompt` (`CryptoObject`) with staged key rotation and automatic invalidation on biometric enrollment changes.
- **Runtime & Memory Hardening:** Mutable zero-filled `SecretChars` / `SecretBytes` buffers, `FLAG_SECURE` across activities/dialogs/bottom sheets, `android:allowBackup="false"`, atomic temp-write + `fsync` + verify + rename persistence, background/screen-off/idle auto-lock, and 30-second auto-clearing sensitive clipboard.
- **Material 3 Adaptive Vault UI:** Create, unlock, search, filter, view, edit, soft-delete (Recycle Bin), and restore entry password history, with TOTP URI support and custom protected fields.
- **Cryptographic Password & Passphrase Generator:** CSPRNG-backed random passwords and EFF diceware passphrases with strength/entropy analysis and encrypted KDBX-stored generator history.
- **SAF Backup & Conflict-Free Merge:** Encrypted `.kdbx` export and import via Storage Access Framework with visual diff review and entry-level conflict resolution.
- **Emergency Kit PDF Export:** Offline PDF export containing vault KDF parameters and optional 128-bit Secret Key.
- **Release Packaging & Branding:** v3 Smoothed Split-Spine `"D"` adaptive launcher icon, Android 12+ splash screen (`Theme.Deadbolt.Splash`), R8 minification, and resource shrinking (`targetSdk = 37`).
