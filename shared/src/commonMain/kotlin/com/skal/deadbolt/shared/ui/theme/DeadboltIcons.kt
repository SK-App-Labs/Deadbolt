package com.skal.deadbolt.shared.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Lightweight, zero-dependency Compose [ImageVector] icons for Deadbolt's security UI.
 */
object DeadboltIcons {

    val Shield: ImageVector by lazy {
        icon("Shield") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 2f)
                lineTo(4f, 5.5f)
                verticalLineTo(11.5f)
                curveTo(4f, 16.5f, 7.4f, 20.8f, 12f, 22f)
                curveTo(16.6f, 20.8f, 20f, 16.5f, 20f, 11.5f)
                verticalLineTo(5.5f)
                close()
            }
        }
    }

    val Lock: ImageVector by lazy {
        icon("Lock") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 11f)
                horizontalLineTo(18f)
                verticalLineTo(20f)
                horizontalLineTo(6f)
                close()
                moveTo(8f, 11f)
                verticalLineTo(7.5f)
                curveTo(8f, 5.3f, 9.8f, 3.5f, 12f, 3.5f)
                curveTo(14.2f, 3.5f, 16f, 5.3f, 16f, 7.5f)
                verticalLineTo(11f)
            }
        }
    }

    val Key: ImageVector by lazy {
        icon("Key") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(7.5f, 14.5f)
                curveTo(5.5f, 14.5f, 4f, 13f, 4f, 11f)
                curveTo(4f, 9f, 5.5f, 7.5f, 7.5f, 7.5f)
                curveTo(9.5f, 7.5f, 11f, 9f, 11f, 11f)
                curveTo(11f, 13f, 9.5f, 14.5f, 7.5f, 14.5f)
                moveTo(11f, 11f)
                horizontalLineTo(20f)
                moveTo(17f, 11f)
                verticalLineTo(14f)
                moveTo(20f, 11f)
                verticalLineTo(14f)
            }
        }
    }

    val Settings: ImageVector by lazy {
        icon("Settings") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 8.5f)
                curveTo(10.1f, 8.5f, 8.5f, 10.1f, 8.5f, 12f)
                curveTo(8.5f, 13.9f, 10.1f, 15.5f, 12f, 15.5f)
                curveTo(13.9f, 15.5f, 15.5f, 13.9f, 15.5f, 12f)
                curveTo(15.5f, 10.1f, 13.9f, 8.5f, 12f, 8.5f)
                moveTo(12f, 3f)
                verticalLineTo(5.5f)
                moveTo(12f, 18.5f)
                verticalLineTo(21f)
                moveTo(3f, 12f)
                horizontalLineTo(5.5f)
                moveTo(18.5f, 12f)
                horizontalLineTo(21f)
            }
        }
    }

    val Backup: ImageVector by lazy {
        icon("Backup") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 15f)
                verticalLineTo(4f)
                moveTo(8f, 8f)
                lineTo(12f, 4f)
                lineTo(16f, 8f)
                moveTo(4f, 16f)
                verticalLineTo(19f)
                horizontalLineTo(20f)
                verticalLineTo(16f)
            }
        }
    }

    val Biometric: ImageVector by lazy {
        icon("Biometric") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
                pathFillType = PathFillType.NonZero
            ) {
                moveTo(7f, 10f)
                curveTo(7f, 7.2f, 9.2f, 5f, 12f, 5f)
                curveTo(14.8f, 5f, 17f, 7.2f, 17f, 10f)
                verticalLineTo(14f)
                moveTo(10f, 10f)
                curveTo(10f, 8.9f, 10.9f, 8f, 12f, 8f)
                curveTo(13.1f, 8f, 14f, 8.9f, 14f, 10f)
                verticalLineTo(16f)
                moveTo(12f, 11f)
                verticalLineTo(19f)
            }
        }
    }

    val Visibility: ImageVector by lazy {
        icon("Visibility") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(2f, 12f)
                curveTo(4.5f, 7.5f, 8f, 5.5f, 12f, 5.5f)
                curveTo(16f, 5.5f, 19.5f, 7.5f, 22f, 12f)
                curveTo(19.5f, 16.5f, 16f, 18.5f, 12f, 18.5f)
                curveTo(8f, 18.5f, 4.5f, 16.5f, 2f, 12f)
                moveTo(12f, 14.5f)
                arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 12f, 9.5f)
                arcTo(2.5f, 2.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 12f, 14.5f)
            }
        }
    }

    val VisibilityOff: ImageVector by lazy {
        icon("VisibilityOff") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(3f, 3f)
                lineTo(21f, 21f)
                moveTo(6.5f, 7.5f)
                curveTo(4.6f, 8.8f, 3.1f, 10.3f, 2f, 12f)
                curveTo(4.5f, 16.5f, 8f, 18.5f, 12f, 18.5f)
                curveTo(13.8f, 18.5f, 15.5f, 18.1f, 17f, 17.2f)
                moveTo(10.5f, 5.7f)
                curveTo(11f, 5.6f, 11.5f, 5.5f, 12f, 5.5f)
                curveTo(16f, 5.5f, 19.5f, 7.5f, 22f, 12f)
                curveTo(21.3f, 13.2f, 20.5f, 14.3f, 19.5f, 15.2f)
            }
        }
    }

    val ContentCopy: ImageVector by lazy {
        icon("ContentCopy") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(9f, 9f)
                horizontalLineTo(20f)
                verticalLineTo(20f)
                horizontalLineTo(9f)
                close()
                moveTo(5f, 15f)
                horizontalLineTo(4f)
                verticalLineTo(4f)
                horizontalLineTo(15f)
                verticalLineTo(5f)
            }
        }
    }

    val UploadFile: ImageVector by lazy {
        icon("UploadFile") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 3f)
                horizontalLineTo(14f)
                lineTo(18f, 7f)
                verticalLineTo(21f)
                horizontalLineTo(6f)
                close()
                moveTo(12f, 17f)
                verticalLineTo(11f)
                moveTo(9.5f, 13.5f)
                lineTo(12f, 11f)
                lineTo(14.5f, 13.5f)
            }
        }
    }

    val Download: ImageVector by lazy {
        icon("Download") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 4f)
                verticalLineTo(15f)
                moveTo(8f, 11.5f)
                lineTo(12f, 15.5f)
                lineTo(16f, 11.5f)
                moveTo(5f, 19f)
                horizontalLineTo(19f)
            }
        }
    }

    private fun icon(name: String, block: ImageVector.Builder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).apply(block).build()
}
