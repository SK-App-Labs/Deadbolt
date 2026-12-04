# Deadbolt R8 / ProGuard keep rules

# Bouncy Castle lightweight & JCE primitives (Argon2id, ChaCha20, AES-GCM, SHA/HMAC)
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters** { *; }
-keep class org.bouncycastle.crypto.engines.ChaCha7539Engine { *; }
-keep class org.bouncycastle.crypto.modes.GCMBlockCipher { *; }

# AndroidX BiometricPrompt & Fragment reflection
-keep class androidx.biometric.** { *; }

# Keep Deadbolt security bridge entry points
-keep class com.skal.deadbolt.MainActivity { *; }
