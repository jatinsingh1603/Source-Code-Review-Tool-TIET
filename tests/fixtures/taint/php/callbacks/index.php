<?php
// array_map returns what the function it is given returns, and nothing else of the array.
$db = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'app');
$pdo = new PDO('mysql:host=localhost;dbname=app');

function in_list($db, $values)
{
    return mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $values) . ')'); // taint: http_param.sql
}

function clean($value)
{
    return (int) $value;
}

$ids = array_map(fn($id) => (int) $id, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(static function ($id) { return intval($id); }, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(fn(int $id) => $id, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(fn($id) => clean($id), $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(intval(...), $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(clean(...), $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$number = fn($id) => (int) $id;
$ids = array_map($number, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$ids = array_map(fn($id) => $pdo->quote($id), $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')');
$marks = array_map(fn($id) => '?', $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $marks) . ')');

in_list($db, array_map(fn($id) => trim($id), $_GET['ids']));
$ids = array_map(function ($id) { $number = (int) $id; return $id; }, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')'); // taint: http_param.sql
$ids = array_map(fn($id, $name) => (int) $id . $name, [1, 2], $_GET['names']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')'); // taint: http_param.sql
$text = $_GET['text'];
$ids = array_map(fn($id) => $id . $text, [1, 2]);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')'); // taint: http_param.sql
$ids = array_map(fn($id) => $_GET['more'], [1, 2]);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')'); // taint: http_param.sql
$ids = array_map($unknown, $_GET['ids']);
mysqli_query($db, 'SELECT name FROM users WHERE id IN (' . implode(',', $ids) . ')'); // taint: http_param.sql

// the parameter of the function hides a variable of the same name and does not change it
$text = $_GET['text'];
$numbers = array_map(fn($text) => (int) $text, [1, 2]);
mysqli_query($db, "SELECT name FROM users WHERE name = '$text'"); // taint: http_param.sql
$text = 'fixed';
$numbers = array_map(fn($text) => $text, $_GET['ids']);
mysqli_query($db, "SELECT name FROM users WHERE name = '$text'");

// a function that is written outside every other one is followed as well
array_walk($_GET['ids'], function ($id) use ($db) {
    mysqli_query($db, "SELECT name FROM users WHERE id = $id"); // taint: http_param.sql
});
