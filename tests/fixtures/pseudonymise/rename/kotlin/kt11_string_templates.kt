package com.thapar.notify

fun reminderText(studentName: String, pendingFees: Long, dueMonth: String): String {
    val greeting = "Dear $studentName"
    return "$greeting, please pay ${pendingFees / 100} rupees before ${dueMonth.uppercase()}"
}
