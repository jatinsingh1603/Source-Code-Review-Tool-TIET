<?php

require __DIR__ . '/../vendor/autoload.php';

use Shop\Service\Orders;

$orders = new Orders();
$rows = $orders->byName($_GET['name'], $_GET['page']);
