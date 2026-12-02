package com.skal.deadbolt.shared

import androidx.compose.ui.unit.dp
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import kotlin.test.Test
import kotlin.test.assertEquals

class WindowWidthClassTest {

    @Test
    fun widthBreakpointsClassifyCompactMediumAndExpandedCorrectly() {
        assertEquals(WindowWidthClass.COMPACT, WindowWidthClass.fromWidth(0.dp))
        assertEquals(WindowWidthClass.COMPACT, WindowWidthClass.fromWidth(360.dp))
        assertEquals(WindowWidthClass.COMPACT, WindowWidthClass.fromWidth(599.dp))

        assertEquals(WindowWidthClass.MEDIUM, WindowWidthClass.fromWidth(600.dp))
        assertEquals(WindowWidthClass.MEDIUM, WindowWidthClass.fromWidth(720.dp))
        assertEquals(WindowWidthClass.MEDIUM, WindowWidthClass.fromWidth(839.dp))

        assertEquals(WindowWidthClass.EXPANDED, WindowWidthClass.fromWidth(840.dp))
        assertEquals(WindowWidthClass.EXPANDED, WindowWidthClass.fromWidth(1280.dp))
    }
}
