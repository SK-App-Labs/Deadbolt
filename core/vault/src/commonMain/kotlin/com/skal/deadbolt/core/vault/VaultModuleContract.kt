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

package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.CryptoModuleMetadata

/**
 * Step 0 placeholder contract establishing `:core:vault` and verifying its dependency on `:core:crypto`.
 * KDBX 4.1 parsing, atomic writes, and conflict-free entry merge are implemented in later steps.
 */
object VaultModuleMetadata {
    const val MODULE_NAME: String = "core:vault"
    const val VAULT_FORMAT_VERSION: String = "KDBX 4.1"
    const val REQUIRED_DEK_SIZE_BITS: Int = CryptoModuleMetadata.DEK_SIZE_BITS
}

/**
 * Marker interface for future vault repository contracts.
 */
interface VaultRepositoryContract
