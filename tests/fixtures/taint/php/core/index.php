<?php
require_once 'db.php';

$name = $_GET['name'];
$conn = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'shop');
mysqli_query($conn, "SELECT * FROM users WHERE name = '$name'"); // taint: http_param.sql
mysqli_query($conn, "SELECT * FROM users WHERE id = " . (int) $_GET['id']);
mysqli_query($conn, "SELECT * FROM users WHERE id = " . intval($_GET['id']));
$safe = mysqli_real_escape_string($conn, $name);
mysqli_query($conn, "SELECT * FROM users WHERE name = '$safe'");

$pdo = new PDO('sqlite:/srv/shop.db');
$statement = $pdo->prepare('SELECT * FROM users WHERE name = ?');
$statement->execute([$name]);
$pdo->query("SELECT * FROM t ORDER BY " . $_POST['sort']); // taint: http_param.sql

function listing(PDO $db)
{
    $columns = ['name' => 1, 'created' => 1];
    $sort = $_GET['sort'] ?? 'name';
    if (!isset($columns[$sort])) {
        return [];
    }
    return $db->query("SELECT * FROM t ORDER BY $sort")->fetchAll();
}

function report()
{
    global $pdo;
    $day = $_REQUEST['day'];
    if (!in_array($day, ['mon', 'tue'], true)) {
        exit('no such day');
    }
    $pdo->exec("DELETE FROM report WHERE day = '$day'");
    $pdo->exec("DELETE FROM report WHERE week = '{$_REQUEST['week']}'"); // taint: http_param.sql
}

system('ping ' . $_GET['host']); // taint: http_param.shell
system('ping ' . escapeshellarg($_GET['host']));
echo `ls {$_GET['dir']}`; // taint: http_param.shell
exec("convert " . $_FILES['photo']['name']); // taint: http_upload.shell
move_uploaded_file($_FILES['photo']['tmp_name'], '/srv/' . $_FILES['photo']['name']); // taint: http_upload.path
move_uploaded_file($_FILES['photo']['tmp_name'], '/srv/' . basename($_FILES['photo']['name']));
include 'pages/' . $_GET['page'] . '.php'; // taint: http_param.path

$settings = unserialize($_COOKIE['settings']); // taint: http_cookie.deserialise
$settings = unserialize($_COOKIE['settings'], ['allowed_classes' => false]);
$order = json_decode(file_get_contents('php://input'), true);
file_put_contents('/srv/orders/' . $order['id'], 'x'); // taint: http_body.path

header('Location: ' . $_GET['next']); // taint: http_param.redirect
header('X-Name: ' . $_GET['next']);

$curl = curl_init();
curl_setopt($curl, CURLOPT_URL, $_GET['feed']); // taint: http_param.http
curl_setopt($curl, CURLOPT_USERAGENT, $_GET['agent']);

$port = filter_input(INPUT_GET, 'port', FILTER_VALIDATE_INT);
$email = filter_var($_POST['email'], FILTER_VALIDATE_EMAIL);
system("probe --port $port");
$document = simplexml_load_string($_POST['xml']);
$document = simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT); // taint: http_param.xml
foreach ($_POST as $field => $value) {
    $pdo->exec("UPDATE t SET $field = 1"); // taint: http_param.sql
}

if (!is_numeric($_GET['total'])) {
    die('not a number');
}
$pdo->exec("UPDATE t SET total = {$_GET['total']}");
if ($port > 0) {
    if (!is_numeric($_GET['price'])) {
        die('not a number');
    }
}
$pdo->exec("UPDATE t SET price = {$_GET['price']}"); // taint: http_param.sql

$row = ['name' => $_GET['name'], 'kind' => 'user'];
echo $row['kind'];
echo $row['name']; // taint: http_param.html
$row[$_GET['key']] = $_GET['value'];
echo $row['kind']; // taint: http_param.html
call_user_func($_GET['action']); // taint: http_param.code
?>
<h1>Hello <?= $name // taint: http_param.html
?></h1>
<h2><?= htmlspecialchars($name) ?></h2>
<p><?php echo $_SERVER['HTTP_USER_AGENT']; // taint: http_header.html
?></p>
<p><?php echo $_SERVER['SERVER_NAME'], count($_GET), strlen($name) ?></p>
