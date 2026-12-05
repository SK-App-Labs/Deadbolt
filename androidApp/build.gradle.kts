import com.android.build.api.artifact.SingleArtifact
import javax.xml.parsers.DocumentBuilderFactory
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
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
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.fragment)

    implementation(libs.compose.uiToolingPreview)
    debugImplementation(libs.compose.uiTooling)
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
        versionName = "1.0"
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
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

val verifyZeroInternetPermission = tasks.register("verifyZeroInternetPermission") {
    group = "verification"
    description = "Verifies that all Android build variants exclude INTERNET and ACCESS_NETWORK_STATE permissions."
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

        verifyZeroInternetPermission.configure {
            dependsOn(variantGateTask)
        }
    }
}

tasks.matching { it.name == "check" }.configureEach {
    dependsOn(verifyZeroInternetPermission)
}
