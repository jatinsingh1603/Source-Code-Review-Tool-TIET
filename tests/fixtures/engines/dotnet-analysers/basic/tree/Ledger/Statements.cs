using System.Data.SqlClient;
using System.Security.Cryptography;

namespace Ledger;

public class Statements
{
    public SqlCommand ForAccount(SqlConnection connection, string account)
    {
        return new SqlCommand("SELECT * FROM statements WHERE account = '" + account + "'", connection);
    }

    public byte[] Digest(byte[] data)
    {
        return MD5.HashData(data);
    }
}
