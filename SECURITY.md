# Security Policy

## Threat Model & Core Guarantees

**Deadbolt** (`com.skal.deadbolt`) is a strictly offline, zero-network password manager for Android and iOS. Its security posture rests on non-negotiable architectural invariants documented in [ARCHITECTURE.md](./ARCHITECTURE.md):

1. **Zero Network Access:** No `INTERNET` or `ACCESS_NETWORK_STATE` permissions (`tools:node="remove"`), no HTTP/socket/analytics/telemetry libraries, and no network entitlements on iOS.
2. **Vetted Cryptography & CSPRNG:** Standard KDBX 4.1 containers using Argon2id/Argon2d, ChaCha20 or AES-256-CBC + HMAC-SHA-256, and platform CSPRNGs (`SecureRandom` / `SecRandomCopyBytes`).
3. **Strict Memory Hygiene:** Decrypted secrets reside in mutable, explicitly zero-filled `SecretBytes`/`SecretChars` buffers and are wiped on close, error, cancellation, backgrounding, or lock.
4. **Hardware-Backed Biometrics & Surface Protection:** Android StrongBox/TEE (`BiometricPrompt.CryptoObject`) and `FLAG_SECURE`; iOS Secure Enclave (`.biometryCurrentSet`, biometry-only `LAContext`), `PrivacyShieldView`, and `DeadboltSecureFileWiper` zero-overwrite-before-unlink for temporary files.
5. **Verified Atomic Persistence:** All vault writes stage to a temporary file, call `fsync`, verify container integrity, and atomically rename.

## Automated Verification Gates

Anyone auditing or building Deadbolt from source can verify these invariants locally:

```bash
./gradlew :androidApp:verifyZeroInternetPermission \
          :androidApp:verifyStaticSecurityInvariants \
          :core:crypto:testAndroidHostTest \
          :core:vault:testAndroidHostTest \
          :core:generator:testAndroidHostTest \
          :core:platform:testAndroidHostTest \
          :shared:testAndroidHostTest \
          :androidApp:testDebugUnitTest
```

These gates inspect the merged Android manifest XML, scan production Kotlin & Swift sources for banned PRNGs/network APIs and missing `FLAG_SECURE`, and verify that headless `:core:*` modules contain zero Compose UI dependencies.

## Verifying Release Artifacts

Each GitHub Release includes `Deadbolt-v<version>.apk`, `Deadbolt-v<version>.aab`, and `Deadbolt-v<version>-checksums.sha256` produced directly by [`.github/workflows/release.yml`](.github/workflows/release.yml).

```bash
# Verify file checksums
sha256sum -c Deadbolt-v1.0.1-checksums.sha256

# Verify APK signing certificate
apksigner verify --print-certs Deadbolt-v1.0.1.apk
```

## Supported Versions

| Version | Status |
| :--- | :--- |
| `1.0.x` | Supported (V1 Release — Maintenance & Security Fixes) |

## Reporting a Vulnerability

If you discover a security vulnerability in Deadbolt:

1. **Please do not open a public GitHub issue** with exploit details or sensitive vulnerability findings before maintainers can investigate.
2. Report privately via **GitHub Security Advisories** (`Security` → `Advisories` → `Report a vulnerability` on this repository).
3. Include affected files/symbols, reproduction steps, and the security invariant impacted (e.g., memory hygiene, KDBX parsing, Android Autofill pinning, iOS AutoFill extension lifecycle).
