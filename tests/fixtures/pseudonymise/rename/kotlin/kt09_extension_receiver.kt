package com.thapar.attendance

class AttendanceSheet(val presentDays: Int, val workingDays: Int)

fun AttendanceSheet.percentage(): Double = presentDays * 100.0 / workingDays

fun AttendanceSheet.isShortOf(minimumPercent: Double): Boolean = this.percentage() < minimumPercent
