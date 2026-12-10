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

package com.skal.deadbolt.core.crypto

/**
 * Step 0 placeholder contract establishing the headless `:core:crypto` module boundary.
 * Cryptographic primitives (Argon2id, AEAD, CSPRNG, zeroizing buffers) are implemented in later steps.
 */
object CryptoModuleMetadata {
    const val MODULE_NAME: String = "core:crypto"
    const val DEK_SIZE_BITS: Int = 256
    const val DEFAULT_ARGON2_MIN_MEMORY_MIB: Int = 19
    const val DEFAULT_ARGON2_MAX_MEMORY_MIB: Int = 32
}

/**
 * Marker interface for future cryptographic engine contracts.
 */
interface CryptoEngineContract

/**
 * Identifies the platform cryptographic provider backend bound by `androidMain` / `iosMain`.
 */
expect val cryptoPlatformTarget: String
