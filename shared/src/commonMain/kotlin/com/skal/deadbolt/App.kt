package com.skal.deadbolt

import androidx.compose.animation.Crossfade
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.onboarding.CreateVaultScreen
import com.skal.deadbolt.shared.ui.shell.AuthenticatedShell
import com.skal.deadbolt.shared.ui.theme.DeadboltMotion
import com.skal.deadbolt.shared.ui.theme.DeadboltTheme
import com.skal.deadbolt.shared.ui.unlock.UnlockVaultScreen

private enum class SessionRouteKey {
    INITIALIZING,
    ONBOARDING,
    LOCKED,
    UNLOCKED
}

@Composable
fun DeadboltApp(
    container: DeadboltAppContainer,
    modifier: Modifier = Modifier
) {
    DeadboltTheme {
        val sessionState by container.sessionManager.state.collectAsState()
        val clipboardState by container.secureClipboard.state.collectAsState()

        BoxWithConstraints(modifier = modifier.fillMaxSize()) {
            val widthClass = WindowWidthClass.fromWidth(maxWidth)
            val routeKey = when (sessionState) {
                VaultSessionState.Initializing -> SessionRouteKey.INITIALIZING
                VaultSessionState.NeedsOnboarding -> SessionRouteKey.ONBOARDING
                is VaultSessionState.Locked -> SessionRouteKey.LOCKED
                is VaultSessionState.Unlocked -> SessionRouteKey.UNLOCKED
            }

            Crossfade(
                targetState = routeKey,
                animationSpec = DeadboltMotion.standardSpec(),
                label = "DeadboltSessionRoute"
            ) { route ->
                when (route) {
                    SessionRouteKey.INITIALIZING -> {
                        Surface(
                            color = MaterialTheme.colorScheme.background,
                            modifier = Modifier.fillMaxSize()
                        ) {
                            Column(
                                verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier.fillMaxSize().padding(24.dp)
                            ) {
                                CircularProgressIndicator()
                                Text(
                                    text = "Initializing Deadbolt...",
                                    style = MaterialTheme.typography.titleMedium
                                )
                                ZeroNetworkBadge()
                            }
                        }
                    }

                    SessionRouteKey.ONBOARDING -> {
                        CreateVaultScreen(container = container)
                    }

                    SessionRouteKey.LOCKED -> {
                        val locked = sessionState as? VaultSessionState.Locked
                        if (locked != null) {
                            UnlockVaultScreen(
                                container = container,
                                lockedState = locked
                            )
                        }
                    }

                    SessionRouteKey.UNLOCKED -> {
                        val unlocked = sessionState as? VaultSessionState.Unlocked
                        if (unlocked != null) {
                            AuthenticatedShell(
                                container = container,
                                unlockedState = unlocked,
                                clipboardState = clipboardState,
                                widthClass = widthClass
                            )
                        }
                    }
                }
            }
        }
    }
}
