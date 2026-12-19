package com.thapar.money

data class Rupees(val paiseAmount: Long) {
    operator fun plus(other: Rupees) = Rupees(paiseAmount + other.paiseAmount)
    operator fun compareTo(other: Rupees): Int = paiseAmount.compareTo(other.paiseAmount)
    operator fun get(index: Int): Long = if (index == 0) paiseAmount / 100 else paiseAmount % 100
}

fun combinedFee(tuitionFee: Rupees, hostelFee: Rupees): Long = (tuitionFee + hostelFee)[0]
