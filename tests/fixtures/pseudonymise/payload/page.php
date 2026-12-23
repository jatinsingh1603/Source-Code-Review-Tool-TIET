<html><head><title>ExampleBank festival loans 73125</title></head>
<?php
namespace ExampleBank\Loans;

use Illuminate\Http\Request;
use ExampleBank\Festival\BorrowerStore;

/** Looks a borrower up. */
final class LoanController extends LoanBase
{
    public function __construct(private BorrowerStore $borrowerStore) {}

    public function findBorrower(Request $request, $connection)
    {
        $borrowerRef = $_GET['borrower_ref'];
        $notice = <<<FESTIVAL
        festival notice for {$borrowerRef}
        FESTIVAL;
        $this->borrowerStore->audit($notice);
        return mysqli_query($connection, "SELECT * FROM festival_loans WHERE ref = '" . $borrowerRef . "'");
    }
}
?>
<body><h1 class="festival">Loans of ExampleBank</h1></body></html>
