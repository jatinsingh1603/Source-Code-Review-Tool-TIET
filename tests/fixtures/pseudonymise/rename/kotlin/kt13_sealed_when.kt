package com.thapar.payments

sealed class PaymentOutcome {
    data class Settled(val receiptId: String) : PaymentOutcome()
    data class Declined(val declineReason: String) : PaymentOutcome()
}

fun summarise(outcome: PaymentOutcome): String = when (outcome) {
    is PaymentOutcome.Settled -> outcome.receiptId
    is PaymentOutcome.Declined -> outcome.declineReason
}
