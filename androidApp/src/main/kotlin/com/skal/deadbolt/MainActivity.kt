// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Deadbolt — Strictly offline, zero-network KDBX password manager.
 * Copyright (C) 2026 Sivasubramanian Kubendiran (SKAL Studios)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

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
