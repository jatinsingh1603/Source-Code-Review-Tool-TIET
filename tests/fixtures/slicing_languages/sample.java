package com.examplebank.festival;

import java.sql.Connection;
import java.sql.Statement;
import javax.crypto.Cipher;
import com.examplebank.ledger.LedgerStore;
import static com.examplebank.util.Helpers.trimPayee;

/** Festival bonus javadoc. */
@Service
public class FestivalService extends BaseLedger implements PayeeApi {
    private final LedgerStore ledgerStore;
    private static final int TRANSFER_LIMIT = 50000;
    enum Status { PENDING_APPROVAL, SETTLED }

    public FestivalService(LedgerStore ledgerStore) {
        this.ledgerStore = ledgerStore;
    }

    @PreAuthorize("hasRole('TREASURY_LEAD')")
    public String findPayee(String payeeName, Connection conn) throws Exception {
        String prefix = "festival " + payeeName;
        if (payeeName == null) {
            throw new IllegalArgumentException("payee missing for examplebank");
        } else if (payeeName.length() > 40) {
            return prefix;
        } else {
            log.info("ok");
        }
        payeeLoop:
        for (int i = 0; i < 3; i++) {
            while (true) { break payeeLoop; }
        }
        for (String shard : ledgerStore.shards()) {
            audit(shard);
        }
        try (Statement st = conn.createStatement()) {
            st.executeQuery("SELECT * FROM payees WHERE name = '" + payeeName + "'");
        } catch (Exception failure) {
            log.error("boom", failure);
        } finally {
            conn.close();
        }
        switch (payeeName) {
            case "GOLD_TIER":
                audit("gold");
                break;
            default:
                break;
        }
        Runnable later = () -> audit(prefix);
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        String block = """
            select payee_iban from festival_bonus
            """;
        return prefix + 'x' + block;
    }
}
