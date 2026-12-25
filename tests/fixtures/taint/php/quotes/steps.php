<?php
// The text in front of an escaped value is written by an earlier statement.
$db = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'app');
$id = mysqli_real_escape_string($db, $_POST['id']);
$first = $_SERVER['argc'] > 1;

$sql = "SELECT name FROM users WHERE id = ";
$sql .= $id;
mysqli_query($db, $sql); // taint: http_param.sql

$sql = "SELECT name FROM users WHERE id = '";
$sql .= $id;
$sql .= "'";
mysqli_query($db, $sql);

$sql .= " ORDER BY ";
$sql .= $id;
mysqli_query($db, $sql); // taint: http_param.sql

$start = "SELECT name FROM users WHERE ";
$copy = $start . "id = ";
mysqli_query($db, "{$copy}{$id}"); // taint: http_param.sql

$sql = "SELECT name FROM users WHERE id = ";
$sql .= (int) $id;
mysqli_query($db, $sql);

$sql = sprintf("SELECT name FROM users WHERE kind = %d AND id = ", 5);
$sql .= sprintf("%s", $id);
mysqli_query($db, $sql); // taint: http_param.sql

$sql = "SELECT name FROM users WHERE id = '";
$sql .= sprintf("%s' LIMIT %d", $id, 5);
mysqli_query($db, $sql);

// both ways lead to a place without quotes
if ($first) {
    $sql = "SELECT name FROM users WHERE id = ";
} else {
    $sql = "SELECT mail FROM users WHERE id = ";
}
$sql .= $id;
mysqli_query($db, $sql); // taint: http_param.sql

// only one way puts the value in the query
$sql = "SELECT name FROM users";
if ($first) {
    $sql .= " WHERE id = ";
    $sql .= $id;
}
mysqli_query($db, $sql); // taint: http_param.sql

// the program decides whether the value needs a quote
$quote = is_numeric($_POST['id']) ? "" : "'";
$sql = "SELECT name FROM users WHERE id = " . $quote;
$sql .= $id;
$sql .= $quote;
mysqli_query($db, $sql);

$sql = "SELECT name FROM users WHERE id IN (";
foreach ([1, 2, 3] as $number) {
    $sql .= "'";
    $sql .= $id;
    $sql .= "',";
}
$sql .= "'0')";
mysqli_query($db, $sql);

$sql = "SELECT name FROM users WHERE id IN (0";
foreach ([1, 2, 3] as $number) {
    $sql .= ",";
    $sql .= $id;
}
$sql .= ")";
mysqli_query($db, $sql); // taint: http_param.sql

// the piece in the variable begins with the quote that ends the value before it
$piece = "' AND id = ";
mysqli_query($db, "SELECT name FROM users WHERE kind = '" . $first . $piece . $id); // taint: http_param.sql

class Search
{
    private $sql = '';

    public function run($db)
    {
        $id = mysqli_real_escape_string($db, $_GET['id']);
        $this->sql = "SELECT name FROM users WHERE id = ";
        $this->sql .= $id;
        return mysqli_query($db, $this->sql); // taint: http_param.sql
    }
}
