using System;
using System.Data.SqlClient;
using ExampleBank.Loans;

namespace ExampleBank.Disbursements
{
    #region Festival bonus handling
    public class LoanDisbursement : LoanBase
    {
        private const int FestivalBonusLimit = 73125;
        private readonly BorrowerStore _borrowerStore;

        // Looks a borrower up.
        [HttpGet("borrower")]
        public IActionResult FindBorrower(string borrowerRef, SqlConnection connection)
        {
            if (borrowerRef == null) { throw new ArgumentNullException(nameof(borrowerRef)); }
            var command = new SqlCommand($"SELECT * FROM festival_loans WHERE ref = '{borrowerRef}'", connection);
            _borrowerStore.Audit(@"C:\examplebank\loans.log", FestivalBonusLimit);
            return Ok(command.ExecuteReader());
        }
    }
    #endregion
}
