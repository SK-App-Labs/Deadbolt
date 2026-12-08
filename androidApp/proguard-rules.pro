# ==============================================================================
# Deadbolt R8 / ProGuard Full-Mode Rules
# ==============================================================================

# 1. BouncyCastle Lightweight Primitives ONLY
# Deadbolt uses Android platform JCE for AES/SHA/HMAC and ONLY BouncyCastle's
# lightweight org.bouncycastle.crypto.* API for Argon2, ChaCha20, ChaCha20-Poly1305,
# and XChaCha20-Poly1305. Do NOT keep org.bouncycastle.jcajce.provider.**!
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters$Builder { *; }
-keep class org.bouncycastle.crypto.engines.ChaCha7539Engine { *; }
-keep class org.bouncycastle.crypto.modes.AEADCipher { *; }
-keep class org.bouncycastle.crypto.modes.ChaCha20Poly1305 { *; }
-keep class org.bouncycastle.crypto.modes.XChaCha20Poly1305 { *; }
-keep class org.bouncycastle.crypto.params.AEADParameters { *; }
-keep class org.bouncycastle.crypto.params.KeyParameter { *; }
-keep class org.bouncycastle.crypto.params.ParametersWithIV { *; }
-keep class org.bouncycastle.crypto.InvalidCipherTextException { *; }

# 2. AndroidX BiometricPrompt, Fragment & Autofill Inline Suggestions
-keep class androidx.biometric.** { *; }
-keep class androidx.autofill.inline.** { *; }
-dontwarn androidx.autofill.**

# 3. Deadbolt Android Entry Points (Main + Autofill Service & Activities)
-keep class com.skal.deadbolt.MainActivity { *; }
-keep class com.skal.deadbolt.autofill.DeadboltAutofillService { *; }
-keep class com.skal.deadbolt.autofill.AutofillAuthActivity { *; }
-keep class com.skal.deadbolt.autofill.AutofillSaveActivity { *; }

# 4. Strip verbose/debug/info Android Log calls in release bytecode
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}

# 5. Keep line numbers in anonymized stack traces without leaking local variable names
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
