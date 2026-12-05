package com.skal.deadbolt.shared.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.group
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

object DeadboltBrandColors {
    val SurfaceDark = Color(0xFF0E141B)
    val HousingLight = Color(0xFFE6EDF5)
    val BoltSteelBlue = Color(0xFF7AA8D8)
}

/**
 * Canonical Deadbolt v3 Smoothed Split-Spine "D" emblem.
 * Normalized to a 56x56 viewport (translated -26, -26 from the 108x108 launcher grid).
 *
 * @param boltOffsetX Optional horizontal translation in viewport units (e.g. -2.2f to retract on unlock).
 */
fun buildDeadboltMark(
    housingColor: Color = DeadboltBrandColors.HousingLight,
    boltColor: Color = DeadboltBrandColors.BoltSteelBlue,
    boltOffsetX: Float = 0f,
): ImageVector = ImageVector.Builder(
    name = "DeadboltMark",
    defaultWidth = 56.dp,
    defaultHeight = 56.dp,
    viewportWidth = 56f,
    viewportHeight = 56f,
).apply {
    // 1. Left Spine Pillar
    path(fill = SolidColor(housingColor)) {
        moveTo(11f, 7f)
        horizontalLineTo(16f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 19f, 10f)
        verticalLineTo(19.5f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 16.5f, 22f)
        horizontalLineTo(15f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = false, 12.5f, 24.5f)
        verticalLineTo(31.5f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = false, 15f, 34f)
        horizontalLineTo(16.5f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 19f, 36.5f)
        verticalLineTo(46f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 16f, 49f)
        horizontalLineTo(11f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 8f, 46f)
        verticalLineTo(10f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 11f, 7f)
        close()
    }

    // 2. Right Curved Arch (G1 tangent-continuous bowl & strike recess)
    path(fill = SolidColor(housingColor)) {
        moveTo(25.5f, 7f)
        horizontalLineTo(29f)
        arcTo(21f, 21f, 0f, isMoreThanHalf = false, isPositiveArc = true, 50f, 28f)
        arcTo(21f, 21f, 0f, isMoreThanHalf = false, isPositiveArc = true, 29f, 49f)
        horizontalLineTo(25.5f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 22.5f, 46f)
        verticalLineTo(43f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 25.5f, 40f)
        horizontalLineTo(29f)
        arcTo(12f, 12f, 0f, isMoreThanHalf = false, isPositiveArc = false, 38.72f, 35.03f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 40.75f, 34f)
        horizontalLineTo(41f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = false, 43.5f, 31.5f)
        verticalLineTo(24.5f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = false, 41f, 22f)
        horizontalLineTo(40.75f)
        arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 38.72f, 20.97f)
        arcTo(12f, 12f, 0f, isMoreThanHalf = false, isPositiveArc = false, 29f, 16f)
        horizontalLineTo(25.5f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 22.5f, 13f)
        verticalLineTo(10f)
        arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 25.5f, 7f)
        close()
    }

    // 3. Engaged Deadbolt Bar
    group(translationX = boltOffsetX) {
        path(fill = SolidColor(boltColor)) {
            moveTo(17f, 24.5f)
            horizontalLineTo(39f)
            arcTo(2f, 2f, 0f, isMoreThanHalf = false, isPositiveArc = true, 41f, 26.5f)
            verticalLineTo(29.5f)
            arcTo(2f, 2f, 0f, isMoreThanHalf = false, isPositiveArc = true, 39f, 31.5f)
            horizontalLineTo(17f)
            arcTo(2f, 2f, 0f, isMoreThanHalf = false, isPositiveArc = true, 15f, 29.5f)
            verticalLineTo(26.5f)
            arcTo(2f, 2f, 0f, isMoreThanHalf = false, isPositiveArc = true, 17f, 24.5f)
            close()
        }
    }
}.build()

@Composable
fun DeadboltEmblem(
    modifier: Modifier = Modifier,
    size: Dp = 56.dp,
    contentDescription: String? = null,
    housingColor: Color = MaterialTheme.colorScheme.onSurface,
    boltColor: Color = MaterialTheme.colorScheme.primary,
    boltOffsetX: Float = 0f,
) {
    val vector = remember(housingColor, boltColor, boltOffsetX) {
        buildDeadboltMark(
            housingColor = housingColor,
            boltColor = boltColor,
            boltOffsetX = boltOffsetX,
        )
    }
    Image(
        imageVector = vector,
        contentDescription = contentDescription,
        modifier = modifier.size(size),
    )
}
