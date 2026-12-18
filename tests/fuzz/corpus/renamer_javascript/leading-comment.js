

// header comment that the normaliser blanks
const ledger = require("./ledger");
function settle(row) {
  return ledger.total(row.amount, row.payee);
}
