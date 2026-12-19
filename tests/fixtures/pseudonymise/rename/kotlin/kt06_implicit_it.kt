package com.thapar.fees

fun overdueTotals(feeLedger: List<Long>): Long {
    val overdueAmounts = feeLedger.filter { it > 500 }
    return overdueAmounts.map { it * 2 }.sumOf { it }
}
