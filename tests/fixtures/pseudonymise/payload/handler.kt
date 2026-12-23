package com.examplebank.loans

import java.sql.Connection
import com.examplebank.festival.BorrowerStore

const val FESTIVAL_LIMIT = 73125

/** Looks a borrower up. */
class LoanController(private val borrowerStore: BorrowerStore) : LoanBase() {
    fun findBorrower(connection: Connection, borrowerRef: String?): Any {
        loanLoop@ for (loanShard in borrowerStore.shards()) {
            if (loanShard.size > FESTIVAL_LIMIT) continue@loanLoop
            borrowerStore.audit("""festival $loanShard""")
        }
        val statement = connection.createStatement()
        return statement.executeQuery("SELECT * FROM festival_loans WHERE ref = '$borrowerRef'")
    }
}
