package com.examplebank.festival

import java.sql.Connection
import com.examplebank.ledger.LedgerStore

const val TRANSFER_LIMIT = 50000

data class PayeeRecord(val payeeName: String, val festivalBonus: Int)

@RestController
class FestivalController(private val ledgerStore: LedgerStore) : BaseLedger() {
    companion object {
        const val DEFAULT_PAYEE = "default payee"
    }

    @GetMapping("/payee")
    fun findPayee(payeeName: String?, conn: Connection): String {
        val prefix = "festival $payeeName ${ledgerStore.name} report"
        if (payeeName == null) {
            throw IllegalArgumentException("payee missing")
        } else if (payeeName.length > 40) {
            return prefix
        } else {
            audit(prefix)
        }
        festivalLoop@ for (shard in ledgerStore.shards()) {
            if (shard == "x") continue@festivalLoop
            audit(shard)
        }
        var i = 0
        while (i < 3) {
            i++
        }
        try {
            conn.createStatement().executeQuery("SELECT * FROM payees WHERE name = '" + payeeName + "'")
        } catch (failure: Exception) {
            audit("boom")
        } finally {
            conn.close()
        }
        when (payeeName) {
            "GOLD_TIER" -> audit("gold")
            else -> {
                audit("other")
            }
        }
        val later = { bonus: Int -> audit("bonus $bonus") }
        val raw = """
            select payee_iban from festival_bonus
        """
        return prefix
    }

    private fun audit(line: String) = println(line)
}
