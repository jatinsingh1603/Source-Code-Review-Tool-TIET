<?php
declare(strict_types=1);

namespace ExampleBank\Festival;

use ExampleBank\Ledger\LedgerStore;
use Illuminate\Http\Request;

const TRANSFER_LIMIT = 50000;

function audit_payee(string $payeeName): void
{
    echo "audit $payeeName and {$payeeName} done";
}

final class FestivalController extends BaseLedgerController
{
    private LedgerStore $ledgerStore;

    public function __construct(LedgerStore $ledgerStore)
    {
        $this->ledgerStore = $ledgerStore;
    }

    public function findPayee(Request $request, $conn)
    {
        $payeeName = $_GET['payee_name'];
        if ($payeeName === null) {
            throw new \InvalidArgumentException('payee missing');
        } elseif (strlen($payeeName) > 40) {
            http_response_code(403);
            return null;
        } else {
            audit_payee($payeeName);
        }
        foreach ($this->ledgerStore->shards() as $shard) {
            audit_payee($shard);
        }
        for ($i = 0; $i < 3; $i++) {
            audit_payee('x');
        }
        try {
            $rows = mysqli_query($conn, "SELECT * FROM payees WHERE name = '" . $payeeName . "'");
        } catch (\Exception $failure) {
            error_log($failure->getMessage());
        } finally {
            audit_payee('done');
        }
        switch ($payeeName) {
            case 'GOLD_TIER':
                audit_payee('gold');
                break;
            default:
                break;
        }
        $text = <<<FESTIVAL_SQL
        select festival bonus for $payeeName
        FESTIVAL_SQL;
        $later = function ($bonus) use ($payeeName) {
            return $bonus;
        };
        return $rows;
    }
}
?>
<html><body>Welcome to ExampleBank Festival <?= $payeeName ?> portal</body></html>
