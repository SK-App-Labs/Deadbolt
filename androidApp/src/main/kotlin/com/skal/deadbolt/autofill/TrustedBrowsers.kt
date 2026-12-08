package com.skal.deadbolt.autofill

/**
 * Curated allowlist of trusted Android web browsers permitted to supply `ViewNode.webDomain`
 * to [DeadboltAutofillService]. Non-browser native apps embedding a WebView are NEVER trusted
 * to assert an arbitrary `webDomain` (prevents native WebView domain spoofing).
 */
object TrustedBrowsers {

    private val TRUSTED_BROWSER_PACKAGES: Set<String> = setOf(
        // Chromium / Chrome family
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.webview_shell",
        "org.cromite.cromite",
        "app.vanadium.browser",
        "com.kiwibrowser.browser",
        // Privacy / OSS browsers
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "com.duckduckgo.mobile.android",
        "org.torproject.torbrowser",
        "org.torproject.torbrowser_alpha",
        // Firefox / Gecko family
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "org.mozilla.klar",
        "io.github.forkmaintainers.iceraven",
        "org.gnu.icecat",
        // Major vendor browsers
        "com.microsoft.emmx",
        "com.microsoft.emmx.beta",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.sbrowser.beta",
        "com.opera.browser",
        "com.opera.browser.beta",
        "com.opera.mini.native",
        "com.vivaldi.browser",
        "com.vivaldi.browser.snapshot"
    )

    fun isTrustedBrowser(packageName: String?): Boolean =
        packageName != null && packageName in TRUSTED_BROWSER_PACKAGES
}
