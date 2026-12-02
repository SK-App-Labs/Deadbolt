package com.skal.deadbolt.shared

actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1_000L
