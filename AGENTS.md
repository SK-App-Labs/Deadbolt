# Deadbolt Workspace Rules for Coding Agents

Deadbolt (`com.skal.deadbolt`) is a strictly offline, zero-network KMP + Compose Multiplatform password manager. Before modifying any file, read `ARCHITECTURE.md`. The following rules are **non-negotiable** and override convenience shortcuts.

## Hard Security Rules

1. **Zero Network — Absolute Ban**
   - NEVER add `android.permission.INTERNET`, `android.permission.ACCESS_NETWORK_STATE`, or any networking/HTTP/analytics/telemetry dependency to any module.
   - NEVER remove the `tools:node="remove"` entries in `androidApp/src/main/AndroidManifest.xml` or weaken `:androidApp:verifyZeroInternetPermission`.

2. **No Custom Crypto & No Insecure Randomness**
   - NEVER roll custom cryptographic algorithms, KDFs, AEAD constructions, or PRNGs.
   - NEVER use `kotlin.random.Random` or `java.util.Random` for keys, salts, IVs, nonces, or generated passwords/passphrases. Always use platform CSPRNGs (`SecureRandom` / `SecRandomCopyBytes`).

3. **Strict Memory & Logging Hygiene**
   - NEVER hold decrypted secrets, master passwords, DEKs, KEKs, or recovery keys in immutable `String` objects. Use mutable `ByteArray`/`CharArray` buffers and zero-fill (`fill(0)`) immediately after use.
   - NEVER log secret material, keys, passphrases, or decrypted vault entries in any build variant (including `debug`).

4. **Preserve Android & iOS Hardening**
   - NEVER remove or bypass `WindowManager.LayoutParams.FLAG_SECURE` on any Activity, Dialog, or Bottom Sheet.
   - NEVER change `android:allowBackup="false"` or weaken `res/xml/backup_rules.xml` or `res/xml/data_extraction_rules.xml`.
   - NEVER perform non-atomic vault writes (always write temp file -> `fsync` -> verify -> atomic rename).

5. **Enforce Module Boundaries & Toolchain Discipline**
   - Respect the dependency graph in `ARCHITECTURE.md`:
     - `:core:crypto` -> no internal dependencies
     - `:core:vault`, `:core:generator`, `:core:platform` -> depend ONLY on `:core:crypto`
     - `:shared` -> depends on `:core:crypto`, `:core:vault`, `:core:generator`, `:core:platform`
     - `:androidApp` -> depends on `:shared`
   - NEVER add Compose UI plugins or dependencies to any `:core:*` module.
   - Do NOT upgrade/downgrade Kotlin, AGP, Gradle, or Compose versions in `gradle/libs.versions.toml` unless explicitly instructed.
   - Keep all custom Gradle tasks strictly compatible with Gradle Configuration Cache (`org.gradle.configuration-cache=true`).

## Mandatory Verification Before Finishing Any Step

Run and verify ALL of the following commands pass before reporting completion:

```bash
./gradlew :core:crypto:testAndroidHostTest \
          :core:vault:testAndroidHostTest \
          :core:generator:testAndroidHostTest \
          :core:platform:testAndroidHostTest \
          :shared:testAndroidHostTest \
          :androidApp:verifyZeroInternetPermission \
          :androidApp:assembleDebug
```

On macOS with Xcode installed, also run iOS simulator unit tests:

```bash
./gradlew :core:crypto:iosSimulatorArm64Test \
          :core:vault:iosSimulatorArm64Test \
          :core:generator:iosSimulatorArm64Test \
          :core:platform:iosSimulatorArm64Test \
          :shared:iosSimulatorArm64Test
```
