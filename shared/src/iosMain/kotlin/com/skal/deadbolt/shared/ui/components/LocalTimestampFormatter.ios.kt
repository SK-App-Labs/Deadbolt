package com.skal.deadbolt.shared.ui.components

import platform.Foundation.NSCalendar
import platform.Foundation.NSCalendarUnitDay
import platform.Foundation.NSDate
import platform.Foundation.NSDateFormatter
import platform.Foundation.NSLocale
import platform.Foundation.NSTimeZone
import platform.Foundation.dateWithTimeIntervalSince1970
import platform.Foundation.localTimeZone

actual fun formatLocalBackupTimestamp(epochSeconds: Long, nowEpochSeconds: Long): String {
    if (epochSeconds <= 0L) return "Never"
    val target = NSDate.dateWithTimeIntervalSince1970(epochSeconds.toDouble())
    val now = NSDate.dateWithTimeIntervalSince1970(nowEpochSeconds.toDouble())
    val cal = NSCalendar.currentCalendar
    val timeFmt = NSDateFormatter().apply {
        timeZone = NSTimeZone.localTimeZone
        locale = NSLocale("en_US_POSIX")
        dateFormat = "h:mm a"
    }
    if (cal.isDate(target, inSameDayAsDate = now)) return "Today, ${timeFmt.stringFromDate(target)}"
    val yesterday = cal.dateByAddingUnit(NSCalendarUnitDay, value = -1L, toDate = now, options = 0uL)
    if (yesterday != null && cal.isDate(target, inSameDayAsDate = yesterday)) {
        return "Yesterday, ${timeFmt.stringFromDate(target)}"
    }
    val dateFmt = NSDateFormatter().apply {
        timeZone = NSTimeZone.localTimeZone
        locale = NSLocale("en_US_POSIX")
        dateFormat = "MMM d, yyyy"
    }
    return dateFmt.stringFromDate(target)
}
