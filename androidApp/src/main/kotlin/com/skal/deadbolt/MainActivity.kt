package com.skal.deadbolt

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.fragment.app.FragmentActivity
import com.skal.deadbolt.shared.AndroidDeadboltHost

class MainActivity : FragmentActivity() {

    private lateinit var deadboltHost: AndroidDeadboltHost

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        deadboltHost = AndroidDeadboltHost.getOrCreate(applicationContext)
        deadboltHost.attachActivity(this)

        setContent {
            DeadboltApp(container = deadboltHost.container)
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::deadboltHost.isInitialized) {
            deadboltHost.onUserInteraction()
        }
    }

    override fun onDestroy() {
        if (::deadboltHost.isInitialized) {
            deadboltHost.detachActivity(this)
        }
        super.onDestroy()
    }
}
