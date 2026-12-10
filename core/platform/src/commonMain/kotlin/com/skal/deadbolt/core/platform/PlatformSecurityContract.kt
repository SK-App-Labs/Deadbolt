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

package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.crypto.CryptoModuleMetadata

/**
 * Step 0 placeholder contract establishing `:core:platform` and verifying its dependency on `:core:crypto`.
 * Keystore StrongBox, Secure Enclave, SAF/DocumentPicker, and sensitive clipboard hooks are implemented in later steps.
 */
object PlatformModuleMetadata {
    const val MODULE_NAME: String = "core:platform"
    const val CRYPTO_DEPENDENCY: String = CryptoModuleMetadata.MODULE_NAME
    const val CLIPBOARD_AUTO_WIPE_SECONDS: Int = 30
}

/**
 * Marker interface for future hardware-backed platform security contracts.
 */
interface PlatformSecurityContract

/**
 * Identifies the hardware security backend bound by `androidMain` / `iosMain`.
 */
expect val platformSecurityBackend: String
