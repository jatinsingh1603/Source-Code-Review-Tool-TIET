package com.thapar.admission

class Applicant {
    var applicantName: String = ""
    var entranceRank: Int = 0
}

fun buildApplicant(rankInput: Int): Applicant = Applicant().apply {
    applicantName = "pending"
    entranceRank = rankInput
}.also { println(it.entranceRank) }
