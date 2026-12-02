package com.skal.deadbolt

interface Platform {
    val name: String
}

expect fun getPlatform(): Platform
