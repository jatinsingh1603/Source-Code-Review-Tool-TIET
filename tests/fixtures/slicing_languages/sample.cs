using System;
using System.Data.SqlClient;
using ExampleBank.Ledger;

namespace ExampleBank.Festival
{
    #region FestivalSecretRegion
    /// <summary>Festival docs</summary>
    [ApiController]
    [Route("api/festival")]
    public class FestivalController : BaseLedgerController
    {
        private readonly LedgerStore _ledgerStore;
        private const int TransferLimit = 50000;
        public string PayeeName { get; set; } = "default payee";

        public FestivalController(LedgerStore ledgerStore)
        {
            _ledgerStore = ledgerStore;
        }

        [HttpGet("payee")]
        public IActionResult FindPayee(string payeeName, SqlConnection conn)
        {
            var prefix = $"festival {payeeName} report";
            if (payeeName == null)
            {
                throw new ArgumentException("payee missing");
            }
            else if (payeeName.Length > 40)
            {
                return StatusCode(403);
            }
            else
            {
                Audit(prefix);
            }
            foreach (var shard in _ledgerStore.Shards())
            {
                Audit(shard);
            }
            for (int i = 0; i < 3; i++) { Audit("x"); }
            try
            {
                var cmd = new SqlCommand("SELECT * FROM payees WHERE name = '" + payeeName + "'", conn);
                cmd.ExecuteReader();
            }
            catch (SqlException failure) when (failure.Number > 5)
            {
                Audit(failure.Message);
            }
            finally
            {
                conn.Close();
            }
            switch (payeeName)
            {
                case "GOLD_TIER":
                    Audit("gold");
                    break;
                default:
                    break;
            }
            using (var scope = Begin())
            {
                Audit(@"C:\festival\payee");
            }
            Action later = () => { Audit(prefix); };
            return Ok(prefix);
        }
    }
    #endregion
}
