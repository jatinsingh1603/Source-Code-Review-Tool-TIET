<?php
// Escaping the quotes of a value protects a query only where the value stands between quotes.
$db = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'app');
$id = mysqli_real_escape_string($db, $_POST['id']);

mysqli_query($db, "SELECT name FROM users WHERE id = '$id'");
mysqli_query($db, "SELECT name FROM users WHERE id = $id"); // taint: http_param.sql
mysqli_query($db, "SELECT name FROM users WHERE name LIKE '%$id%' AND id = " . $id); // taint: http_param.sql
mysqli_query($db, 'SELECT name FROM users WHERE name = "' . $id . '" LIMIT 1');
mysqli_query($db, 'SELECT name FROM users WHERE name = \'' . $id . '\'');
mysqli_query($db, "SELECT name FROM users ORDER BY " . $id); // taint: http_param.sql
mysqli_query($db, "SELECT name FROM users ORDER BY `$id`"); // taint: http_param.sql

$number = (int) mysqli_real_escape_string($db, $_POST['id']);
mysqli_query($db, "SELECT name FROM users WHERE id = $number");

$quoted = sprintf("SELECT name FROM users WHERE code = '%s' AND kind = '%s'", $id, $id);
mysqli_query($db, $quoted);
$limited = sprintf("SELECT name FROM users WHERE code LIKE '%%%s%%' LIMIT %s", 'a', $id);
mysqli_query($db, $limited); // taint: http_param.sql
$swapped = sprintf('SELECT name FROM users WHERE code = \'%2$s\' LIMIT %1$d', $id, $id);
mysqli_query($db, $swapped);
$twice = sprintf('SELECT name FROM users WHERE code = \'%1$s\' ORDER BY %1$s', $id);
mysqli_query($db, $twice); // taint: http_param.sql

$where = "id = $id";
mysqli_query($db, "SELECT name FROM users WHERE $where"); // taint: http_param.sql
$where = "id = '$id'";
mysqli_query($db, "SELECT name FROM users WHERE $where AND active = 1");

// a query put together in steps: the quote that begins a step may be the one that ends a value
$sql = "SELECT name FROM users WHERE code = '" . $id;
$sql .= "' AND id = " . $id;
mysqli_query($db, $sql); // taint: http_param.sql
$sql = "SELECT name FROM users WHERE code = '" . $id;
$sql .= "' AND kind = '" . $id . "'";
mysqli_query($db, $sql);

function name_of($db, $id)
{
    $safe = mysqli_real_escape_string($db, $id);
    return $safe;
}

mysqli_query($db, "SELECT name FROM users WHERE id = '" . name_of($db, $_GET['id']) . "'");
mysqli_query($db, "SELECT name FROM users WHERE id = " . name_of($db, $_GET['id'])); // taint: http_param.sql

// quoting functions put the quotes there themselves
$link = pg_connect('dbname=app');
pg_query($link, 'SELECT name FROM users WHERE id = ' . pg_escape_literal($link, $_GET['id']));
pg_query($link, 'SELECT name FROM users WHERE id = ' . pg_escape_string($link, $_GET['id'])); // taint: http_param.sql

// a long query is read to the end
mysqli_query($db, "SELECT column_with_a_long_name_0, column_with_a_long_name_1, column_with_a_long_name_2, column_with_a_long_name_3, column_with_a_long_name_4, column_with_a_long_name_5, column_with_a_long_name_6, column_with_a_long_name_7, column_with_a_long_name_8, column_with_a_long_name_9, column_with_a_long_name_10, column_with_a_long_name_11 FROM users WHERE id = $id"); // taint: http_param.sql
mysqli_query($db, "SELECT column_with_a_long_name_0, column_with_a_long_name_1, column_with_a_long_name_2, column_with_a_long_name_3, column_with_a_long_name_4, column_with_a_long_name_5, column_with_a_long_name_6, column_with_a_long_name_7, column_with_a_long_name_8, column_with_a_long_name_9, column_with_a_long_name_10, column_with_a_long_name_11 FROM users WHERE id = '$id'");
