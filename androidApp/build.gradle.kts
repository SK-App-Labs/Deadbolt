import com.android.build.api.artifact.SingleArtifact
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.w3c.dom.Element

plugins {
    alias(libs.plugins.androidApplication)
    alias(libs.plugins.composeCompiler)
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_11
    }
}

dependencies {
    implementation(project(":shared"))

    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.autofill)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.fragment)

    implementation(libs.compose.uiToolingPreview)
    debugImplementation(libs.compose.uiTooling)
    testImplementation("org.jetbrains.kotlin:kotlin-test-junit:${libs.versions.kotlin.get()}")
}

android {
    namespace = "com.skal.deadbolt"
    compileSdk {
        version = release(libs.versions.android.compileSdk.get().toInt()) {
            minorApiLevel = libs.versions.android.compileSdkMinor.get().toInt()
        }
    }

    defaultConfig {
        applicationId = "com.skal.deadbolt"
        minSdk = libs.versions.android.minSdk.get().toInt()
        targetSdk = libs.versions.android.targetSdk.get().toInt()
        versionCode = 1
        versionName = "1.0.0"
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "/META-INF/*.kotlin_module",
                "DebugProbesKt.bin"
            )
        }
    }
    signingConfigs {
        val keystorePath = providers.environmentVariable("DEADBOLT_KEYSTORE_PATH").orNull
        if (!keystorePath.isNullOrBlank()) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = providers.environmentVariable("DEADBOLT_KEYSTORE_PASSWORD").orNull
                keyAlias = providers.environmentVariable("DEADBOLT_KEY_ALIAS").orNull
                keyPassword = providers.environmentVariable("DEADBOLT_KEY_PASSWORD").orNull
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            signingConfigs.findByName("release")?.let { signingConfig = it }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
}

@DisableCachingByDefault(because = "Fast XML security verification gate that must always validate the merged manifest.")
abstract class VerifyZeroInternetPermissionTask : DefaultTask() {

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val mergedManifest: RegularFileProperty

    @get:Input
    abstract val variantName: Property<String>

    @get:Input
    abstract val forbiddenPermissions: ListProperty<String>

    @TaskAction
    fun verify() {
        val manifestFile = mergedManifest.get().asFile
        if (!manifestFile.exists()) {
            throw GradleException(
                "Zero-network security gate failed: merged AndroidManifest.xml not found at ${manifestFile.absolutePath}"
            )
        }

        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        }

        val document = factory.newDocumentBuilder().parse(manifestFile)
        val forbidden = forbiddenPermissions.get().toSet()
        val foundViolations = linkedSetOf<String>()
        val permissionTagNames = listOf("uses-permission", "uses-permission-sdk-23")

        for (tagName in permissionTagNames) {
            val nodes = document.getElementsByTagName(tagName)
            for (index in 0 until nodes.length) {
                val element = nodes.item(index) as? Element ?: continue
                val permissionName = element
                    .getAttributeNS("http://schemas.android.com/apk/res/android", "name")
                    .ifBlank { element.getAttribute("android:name") }

                if (permissionName in forbidden) {
                    foundViolations.add("$tagName:$permissionName")
                }
            }
        }

        if (foundViolations.isNotEmpty()) {
            throw GradleException(
                "Zero-network security gate FAILED for Android variant '${variantName.get()}'. " +
                    "Forbidden network permission(s) found in merged manifest (${manifestFile.absolutePath}): " +
                    foundViolations.joinToString(", ")
            )
        }

        logger.lifecycle(
            "Zero-network security gate PASSED for Android variant '${variantName.get()}': " +
                "0 forbidden network permissions in ${manifestFile.name}."
        )
    }
}

@DisableCachingByDefault(because = "Static security invariant gate must always inspect current sources and merged manifest.")
abstract class VerifyStaticSecurityInvariantsTask : DefaultTask() {

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val mergedManifest: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val productionSourceFiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val coreBuildFiles: ConfigurableFileCollection

    @get:Input
    abstract val repoRootPath: Property<String>

    @TaskAction
    fun verify() {
        val violations = mutableListOf<String>()

        // 1. Verify android:allowBackup="false" in merged manifest
        val manifestText = mergedManifest.get().asFile.readText()
        if (!manifestText.contains("android:allowBackup=\"false\"")) {
            violations.add("Merged AndroidManifest.xml is missing android:allowBackup=\"false\".")
        }

        // 2. Scan production Kotlin & Swift sources for banned PRNGs, network APIs, and missing FLAG_SECURE
        val bannedPatterns = listOf(
            Regex("\\bkotlin\\.random\\.Random\\b") to "Banned insecure PRNG (kotlin.random.Random)",
            Regex("\\bjava\\.util\\.Random\\b") to "Banned insecure PRNG (java.util.Random)",
            Regex("\\bjava\\.net\\.(HttpURLConnection|URL\\(|Socket|ServerSocket)\\b") to "Banned networking API (java.net)",
            Regex("\\b(okhttp3|io\\.ktor\\.client|retrofit2)\\.") to "Banned HTTP client library",
            Regex("\\b(URLSession|NWConnection|CFStreamCreatePairWithSocket)\\b") to "Banned iOS networking API"
        )
        val activityDeclRegex = Regex("\\bclass\\s+\\w+\\s*:\\s*(?:FragmentActivity|ComponentActivity|AppCompatActivity|Activity)\\s*\\(")

        val rootFile = File(repoRootPath.get())
        for (file in productionSourceFiles.files) {
            if (!file.isFile) continue
            val relPath = file.relativeTo(rootFile).invariantSeparatorsPath
            val rawContent = file.readText()
            val codeOnly = stripComments(rawContent)
            for ((regex, reason) in bannedPatterns) {
                if (regex.containsMatchIn(codeOnly)) {
                    violations.add("$reason in $relPath")
                }
            }
            if (relPath.startsWith("androidApp/src/main/") && activityDeclRegex.containsMatchIn(codeOnly)) {
                val hasFlagSecure = codeOnly.contains("applyFlagSecure(") ||
                    codeOnly.contains("attachActivity(") ||
                    codeOnly.contains("FLAG_SECURE")
                if (!hasFlagSecure) {
                    violations.add("Android Activity missing FLAG_SECURE / attachActivity() in $relPath")
                }
            }
        }

        // 3. Verify :core:* build scripts contain zero Compose dependencies
        for (coreBuildFile in coreBuildFiles.files) {
            if (coreBuildFile.isFile && stripComments(coreBuildFile.readText()).contains("compose", ignoreCase = true)) {
                val relPath = coreBuildFile.relativeTo(rootFile).invariantSeparatorsPath
                violations.add("Headless module $relPath references Compose UI!")
            }
        }

        if (violations.isNotEmpty()) {
            throw GradleException(
                "Deadbolt static security invariants FAILED (${violations.size} violations):\n" +
                    violations.joinToString("\n") { "  - $it" }
            )
        }

        logger.lifecycle("Deadbolt static security invariants PASSED (0 violations).")
    }

    private fun stripComments(source: String): String {
        val sb = StringBuilder(source.length)
        var i = 0
        val n = source.length
        while (i < n) {
            val c = source[i]
            when {
                c == '"' -> {
                    // Preserve string literals (handling escapes)
                    sb.append(c)
                    i++
                    while (i < n) {
                        val sc = source[i]
                        sb.append(sc)
                        i++
                        if (sc == '\\' && i < n) {
                            sb.append(source[i])
                            i++
                        } else if (sc == '"') {
                            break
                        }
                    }
                }
                c == '/' && i + 1 < n && source[i + 1] == '/' -> {
                    i += 2
                    while (i < n && source[i] != '\n') i++
                }
                c == '/' && i + 1 < n && source[i + 1] == '*' -> {
                    i += 2
                    while (i + 1 < n && !(source[i] == '*' && source[i + 1] == '/')) i++
                    i = (i + 2).coerceAtMost(n)
                    sb.append(' ')
                }
                else -> {
                    sb.append(c)
                    i++
                }
            }
        }
        return sb.toString()
    }
}

val verifyZeroInternetPermission = tasks.register("verifyZeroInternetPermission") {
    group = "verification"
    description = "Verifies that all Android build variants exclude INTERNET and ACCESS_NETWORK_STATE permissions."
}

val verifyStaticSecurityInvariants = tasks.register("verifyStaticSecurityInvariants") {
    group = "verification"
    description = "Verifies offline, PRNG, FLAG_SECURE, backup, and headless module invariants across all variants."
}

androidComponents {
    onVariants { variant ->
        val capitalizedVariant = variant.name.replaceFirstChar { it.uppercaseChar() }
        val variantGateTask = tasks.register(
            "verifyZeroInternetPermission$capitalizedVariant",
            VerifyZeroInternetPermissionTask::class.java
        ) {
            group = "verification"
            description = "Verifies merged AndroidManifest.xml for '${variant.name}' contains zero network permissions."
            mergedManifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
            variantName.set(variant.name)
            forbiddenPermissions.set(
                listOf(
                    "android.permission.INTERNET",
                    "android.permission.ACCESS_NETWORK_STATE"
                )
            )
        }

        val rootDir = project.rootProject.layout.projectDirectory
        val staticGateTask = tasks.register(
            "verifyStaticSecurityInvariants$capitalizedVariant",
            VerifyStaticSecurityInvariantsTask::class.java
        ) {
            group = "verification"
            description = "Verifies offline, PRNG, FLAG_SECURE, backup, and headless module invariants for '${variant.name}'."
            mergedManifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
            productionSourceFiles.from(
                listOf(
                    "core/crypto/src",
                    "core/vault/src",
                    "core/generator/src",
                    "core/platform/src",
                    "shared/src",
                    "androidApp/src/main",
                    "iosApp/iosApp",
                    "iosApp/DeadboltAutoFillExtension"
                ).map { rel ->
                    rootDir.dir(rel).asFileTree.matching {
                        include("**/*.kt", "**/*.swift")
                        exclude(
                            "**/commonTest/**",
                            "**/androidHostTest/**",
                            "**/androidDeviceTest/**",
                            "**/iosTest/**",
                            "**/build/**"
                        )
                    }
                }
            )
            coreBuildFiles.from(
                listOf(
                    rootDir.file("core/crypto/build.gradle.kts"),
                    rootDir.file("core/vault/build.gradle.kts"),
                    rootDir.file("core/generator/build.gradle.kts"),
                    rootDir.file("core/platform/build.gradle.kts")
                )
            )
            repoRootPath.set(rootDir.asFile.absolutePath)
        }

        verifyZeroInternetPermission.configure {
            dependsOn(variantGateTask)
            dependsOn(staticGateTask)
        }
        verifyStaticSecurityInvariants.configure {
            dependsOn(staticGateTask)
        }
    }
}

tasks.matching { it.name == "check" }.configureEach {
    dependsOn(verifyZeroInternetPermission)
    dependsOn(verifyStaticSecurityInvariants)
}
