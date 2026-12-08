package com.skal.deadbolt.shared.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Lightweight, zero-dependency Compose [ImageVector] icons for Deadbolt's minimalist Material 3 UI.
 * Standardized on a 24dp viewport with 1.9f rounded stroke geometry.
 */
object DeadboltIcons {

    private const val STROKE_WIDTH: Float = 1.9f

    val Shield: ImageVector by lazy {
        icon("Shield") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 2.5f)
                lineTo(4.5f, 5.8f)
                verticalLineTo(11.3f)
                curveTo(4.5f, 16.2f, 7.7f, 20.3f, 12f, 21.5f)
                curveTo(16.3f, 20.3f, 19.5f, 16.2f, 19.5f, 11.3f)
                verticalLineTo(5.8f)
                close()
                moveTo(9.2f, 12.1f)
                lineTo(11.2f, 14.1f)
                lineTo(15.1f, 10.2f)
            }
        }
    }

    val Lock: ImageVector by lazy {
        icon("Lock") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6.5f, 11f)
                horizontalLineTo(17.5f)
                curveTo(18.3f, 11f, 19f, 11.7f, 19f, 12.5f)
                verticalLineTo(19f)
                curveTo(19f, 19.8f, 18.3f, 20.5f, 17.5f, 20.5f)
                horizontalLineTo(6.5f)
                curveTo(5.7f, 20.5f, 5f, 19.8f, 5f, 19f)
                verticalLineTo(12.5f)
                curveTo(5f, 11.7f, 5.7f, 11f, 6.5f, 11f)
                close()
                moveTo(8.2f, 11f)
                verticalLineTo(7.7f)
                curveTo(8.2f, 5.4f, 9.9f, 3.5f, 12f, 3.5f)
                curveTo(14.1f, 3.5f, 15.8f, 5.4f, 15.8f, 7.7f)
                verticalLineTo(11f)
            }
        }
    }

    val Key: ImageVector by lazy {
        icon("Key") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(7.5f, 15f)
                arcTo(3.5f, 3.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 7.5f, 8f)
                arcTo(3.5f, 3.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 7.5f, 15f)
                moveTo(11f, 11.5f)
                horizontalLineTo(20f)
                moveTo(17f, 11.5f)
                verticalLineTo(14.5f)
                moveTo(20f, 11.5f)
                verticalLineTo(14.5f)
            }
        }
    }

    val Settings: ImageVector by lazy {
        icon("Settings") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Symmetrical 8-tooth rounded gear via polar loop
                val cx = 12f
                val cy = 12f
                val teeth = 8
                val innerR = 6.7f
                val outerR = 9.3f
                val steps = teeth * 4
                for (i in 0 until steps) {
                    val angle = (2.0 * PI * i / steps) - (PI / 2.0)
                    val phase = i % 4
                    val r = if (phase == 1 || phase == 2) outerR else innerR
                    val x = cx + (r * cos(angle)).toFloat()
                    val y = cy + (r * sin(angle)).toFloat()
                    if (i == 0) moveTo(x, y) else lineTo(x, y)
                }
                close()
                // Inner 3f center circle
                moveTo(12f, 9f)
                arcTo(3f, 3f, 0f, isMoreThanHalf = true, isPositiveArc = true, 12f, 15f)
                arcTo(3f, 3f, 0f, isMoreThanHalf = false, isPositiveArc = true, 12f, 9f)
            }
        }
    }

    val Backup: ImageVector by lazy {
        icon("Backup") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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
                strokeLineWidth = STROKE_WIDTH,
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

    val Search: ImageVector by lazy {
        icon("Search") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(10.5f, 4f)
                arcTo(6.5f, 6.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 10.49f, 4f)
                moveTo(15.5f, 15.5f)
                lineTo(20.5f, 20.5f)
            }
        }
    }

    val Close: ImageVector by lazy {
        icon("Close") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 6f)
                lineTo(18f, 18f)
                moveTo(18f, 6f)
                lineTo(6f, 18f)
            }
        }
    }

    val Add: ImageVector by lazy {
        icon("Add") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 5f)
                verticalLineTo(19f)
                moveTo(5f, 12f)
                horizontalLineTo(19f)
            }
        }
    }

    val Edit: ImageVector by lazy {
        icon("Edit") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(4f, 20f)
                horizontalLineTo(8f)
                lineTo(19f, 9f)
                lineTo(15f, 5f)
                lineTo(4f, 16f)
                close()
            }
        }
    }

    val Delete: ImageVector by lazy {
        icon("Delete") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(5f, 7f)
                horizontalLineTo(19f)
                moveTo(9f, 7f)
                verticalLineTo(4f)
                horizontalLineTo(15f)
                verticalLineTo(7f)
                moveTo(7f, 7f)
                verticalLineTo(20f)
                horizontalLineTo(17f)
                verticalLineTo(7f)
            }
        }
    }

    val Restore: ImageVector by lazy {
        icon("Restore") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(4f, 10f)
                horizontalLineTo(9f)
                moveTo(4f, 10f)
                verticalLineTo(5f)
                moveTo(5f, 10f)
                curveTo(6.3f, 6.8f, 9.5f, 5f, 13f, 5.2f)
                curveTo(17f, 5.5f, 20f, 8.8f, 20f, 12.8f)
                curveTo(20f, 16.8f, 16.8f, 20f, 12.8f, 20f)
                curveTo(9.8f, 20f, 7.2f, 18.2f, 6f, 15.5f)
            }
        }
    }

    val ArrowBack: ImageVector by lazy {
        icon("ArrowBack") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(19f, 12f)
                horizontalLineTo(5f)
                moveTo(11f, 6f)
                lineTo(5f, 12f)
                lineTo(11f, 18f)
            }
        }
    }

    val Refresh: ImageVector by lazy {
        icon("Refresh") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(20f, 11f)
                curveTo(19.5f, 7f, 16.1f, 4f, 12f, 4f)
                curveTo(7.6f, 4f, 4f, 7.6f, 4f, 12f)
                curveTo(4f, 16.4f, 7.6f, 20f, 12f, 20f)
                curveTo(15.2f, 20f, 18f, 18.1f, 19.3f, 15.3f)
                moveTo(20f, 5f)
                verticalLineTo(11f)
                horizontalLineTo(14f)
            }
        }
    }

    val History: ImageVector by lazy {
        icon("History") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 4f)
                arcTo(8f, 8f, 0f, isMoreThanHalf = true, isPositiveArc = true, 4.5f, 15f)
                moveTo(12f, 8f)
                verticalLineTo(12.5f)
                lineTo(15f, 14.5f)
            }
        }
    }

    val Person: ImageVector by lazy {
        icon("Person") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 11.5f)
                arcTo(3.5f, 3.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 12f, 4.5f)
                arcTo(3.5f, 3.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 12f, 11.5f)
                moveTo(5f, 20f)
                curveTo(5f, 16.5f, 8.1f, 14.5f, 12f, 14.5f)
                curveTo(15.9f, 14.5f, 19f, 16.5f, 19f, 20f)
            }
        }
    }

    val Check: ImageVector by lazy {
        icon("Check") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(5f, 12.5f)
                lineTo(9.5f, 17f)
                lineTo(19f, 7.5f)
            }
        }
    }

    val Warning: ImageVector by lazy {
        icon("Warning") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 3f)
                lineTo(21f, 19f)
                horizontalLineTo(3f)
                close()
                moveTo(12f, 9f)
                verticalLineTo(13.5f)
                moveTo(12f, 16.5f)
                verticalLineTo(16.8f)
            }
        }
    }

    val AutoAwesome: ImageVector by lazy {
        icon("AutoAwesome") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 3f)
                lineTo(14f, 9f)
                lineTo(20f, 11f)
                lineTo(14f, 13f)
                lineTo(12f, 19f)
                lineTo(10f, 13f)
                lineTo(4f, 11f)
                lineTo(10f, 9f)
                close()
            }
        }
    }

    val ExpandMore: ImageVector by lazy {
        icon("ExpandMore") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 9f)
                lineTo(12f, 15f)
                lineTo(18f, 9f)
            }
        }
    }

    val ExpandLess: ImageVector by lazy {
        icon("ExpandLess") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 15f)
                lineTo(12f, 9f)
                lineTo(18f, 15f)
            }
        }
    }

    val Merge: ImageVector by lazy {
        icon("Merge") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(7f, 4f)
                verticalLineTo(11f)
                lineTo(12f, 15f)
                verticalLineTo(20f)
                moveTo(17f, 4f)
                verticalLineTo(11f)
                lineTo(12f, 15f)
            }
        }
    }

    val MoreVert: ImageVector by lazy {
        icon("MoreVert") {
            for (y in listOf(6f, 12f, 18f)) {
                path(fill = SolidColor(Color.Black)) {
                    moveTo(12f, y - 1.5f)
                    arcTo(1.5f, 1.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 12f, y + 1.5f)
                    arcTo(1.5f, 1.5f, 0f, isMoreThanHalf = false, isPositiveArc = true, 12f, y - 1.5f)
                }
            }
        }
    }

    val ChevronDown: ImageVector by lazy {
        icon("ChevronDown") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 9f)
                lineTo(12f, 15f)
                lineTo(18f, 9f)
            }
        }
    }

    val ChevronRight: ImageVector by lazy {
        icon("ChevronRight") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(9f, 6f)
                lineTo(15f, 12f)
                lineTo(9f, 18f)
            }
        }
    }

    val Description: ImageVector by lazy {
        icon("Description") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(6f, 3f)
                horizontalLineTo(14f)
                lineTo(18f, 7f)
                verticalLineTo(21f)
                horizontalLineTo(6f)
                close()
                moveTo(14f, 3f)
                verticalLineTo(7f)
                horizontalLineTo(18f)
                moveTo(9f, 12f)
                horizontalLineTo(15f)
                moveTo(9f, 16f)
                horizontalLineTo(15f)
            }
        }
    }

    val Timer: ImageVector by lazy {
        icon("Timer") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(9.5f, 3f)
                horizontalLineTo(14.5f)
                moveTo(12f, 13f)
                lineTo(15f, 10f)
                moveTo(12f, 6f)
                arcTo(7.5f, 7.5f, 0f, isMoreThanHalf = true, isPositiveArc = true, 11.99f, 6f)
            }
        }
    }

    val Folder: ImageVector by lazy {
        icon("Folder") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(3f, 6.5f)
                curveTo(3f, 5.4f, 3.9f, 4.5f, 5f, 4.5f)
                horizontalLineTo(9.5f)
                lineTo(11.5f, 7f)
                horizontalLineTo(19f)
                curveTo(20.1f, 7f, 21f, 7.9f, 21f, 9f)
                verticalLineTo(17.5f)
                curveTo(21f, 18.6f, 20.1f, 19.5f, 19f, 19.5f)
                horizontalLineTo(5f)
                curveTo(3.9f, 19.5f, 3f, 18.6f, 3f, 17.5f)
                close()
            }
        }
    }

    val CreateNewFolder: ImageVector by lazy {
        icon("CreateNewFolder") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(3f, 6.5f)
                curveTo(3f, 5.4f, 3.9f, 4.5f, 5f, 4.5f)
                horizontalLineTo(9.5f)
                lineTo(11.5f, 7f)
                horizontalLineTo(19f)
                curveTo(20.1f, 7f, 21f, 7.9f, 21f, 9f)
                verticalLineTo(17.5f)
                curveTo(21f, 18.6f, 20.1f, 19.5f, 19f, 19.5f)
                horizontalLineTo(5f)
                curveTo(3.9f, 19.5f, 3f, 18.6f, 3f, 17.5f)
                close()
                moveTo(12f, 10.5f)
                verticalLineTo(16f)
                moveTo(9.25f, 13.25f)
                horizontalLineTo(14.75f)
            }
        }
    }

    val DriveFileMove: ImageVector by lazy {
        icon("DriveFileMove") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(3f, 6.5f)
                curveTo(3f, 5.4f, 3.9f, 4.5f, 5f, 4.5f)
                horizontalLineTo(9.5f)
                lineTo(11.5f, 7f)
                horizontalLineTo(19f)
                curveTo(20.1f, 7f, 21f, 7.9f, 21f, 9f)
                verticalLineTo(17.5f)
                curveTo(21f, 18.6f, 20.1f, 19.5f, 19f, 19.5f)
                horizontalLineTo(5f)
                curveTo(3.9f, 19.5f, 3f, 18.6f, 3f, 17.5f)
                close()
                moveTo(9f, 13.25f)
                horizontalLineTo(15f)
                moveTo(12.5f, 10.75f)
                lineTo(15f, 13.25f)
                lineTo(12.5f, 15.75f)
            }
        }
    }

    val AttachFile: ImageVector by lazy {
        icon("AttachFile") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(16.5f, 6.5f)
                verticalLineTo(15f)
                curveTo(16.5f, 17.5f, 14.5f, 19.5f, 12f, 19.5f)
                curveTo(9.5f, 19.5f, 7.5f, 17.5f, 7.5f, 15f)
                verticalLineTo(6.5f)
                curveTo(7.5f, 4.6f, 9f, 3f, 10.9f, 3f)
                curveTo(12.8f, 3f, 14.3f, 4.6f, 14.3f, 6.5f)
                verticalLineTo(14.5f)
                curveTo(14.3f, 15.7f, 13.3f, 16.7f, 12.1f, 16.7f)
                curveTo(10.9f, 16.7f, 9.9f, 15.7f, 9.9f, 14.5f)
                verticalLineTo(7.5f)
            }
        }
    }

    val HealthCheck: ImageVector by lazy {
        icon("HealthCheck") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 20.5f)
                curveTo(12f, 20.5f, 4f, 15.3f, 4f, 9.5f)
                curveTo(4f, 6.6f, 6.2f, 4.5f, 8.9f, 4.5f)
                curveTo(10.4f, 4.5f, 11.4f, 5.2f, 12f, 6.2f)
                curveTo(12.6f, 5.2f, 13.6f, 4.5f, 15.1f, 4.5f)
                curveTo(17.8f, 4.5f, 20f, 6.6f, 20f, 9.5f)
                curveTo(20f, 15.3f, 12f, 20.5f, 12f, 20.5f)
                close()
                moveTo(7.2f, 12f)
                horizontalLineTo(9.8f)
                lineTo(11f, 9.6f)
                lineTo(13f, 14.2f)
                lineTo(14.3f, 12f)
                horizontalLineTo(16.8f)
            }
        }
    }

    val Tune: ImageVector by lazy {
        icon("Tune") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = STROKE_WIDTH,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Row 1
                moveTo(4f, 6.5f)
                horizontalLineTo(13.5f)
                moveTo(17.5f, 6.5f)
                horizontalLineTo(20f)
                moveTo(15.5f, 4.5f)
                arcTo(2f, 2f, 0f, isMoreThanHalf = true, isPositiveArc = true, 15.49f, 4.5f)
                // Row 2
                moveTo(4f, 12f)
                horizontalLineTo(7.5f)
                moveTo(11.5f, 12f)
                horizontalLineTo(20f)
                moveTo(9.5f, 10f)
                arcTo(2f, 2f, 0f, isMoreThanHalf = true, isPositiveArc = true, 9.49f, 10f)
                // Row 3
                moveTo(4f, 17.5f)
                horizontalLineTo(14.5f)
                moveTo(18.5f, 17.5f)
                horizontalLineTo(20f)
                moveTo(16.5f, 15.5f)
                arcTo(2f, 2f, 0f, isMoreThanHalf = true, isPositiveArc = true, 16.49f, 15.5f)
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
