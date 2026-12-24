<?php

function a($c, $id) {
    // ruleid: php.sqli.query-concat
    return mysqli_query($c, "SELECT * FROM t WHERE id = " . $id);
}

function b($pdo, $id) {
    // ruleid: php.sqli.query-concat
    return $pdo->query("SELECT * FROM t WHERE id = $id");
}

function c($pdo, $id) {
    $st = $pdo->prepare("SELECT * FROM t WHERE id = ?");
    // ok: php.sqli.query-concat
    return $st->execute([$id]);
}

function case3($pdo, $name) {
    $sql = "SELECT * FROM users";
    $sql .= " WHERE name = '$name'";
    // ruleid: php.sqli.query-concat
    $pdo->query($sql);
}

function case4($name) {
    // ruleid: php.sqli.query-concat
    DB::select("SELECT * FROM users WHERE name = '$name'");
}

function case5($users, $order) {
    // ruleid: php.sqli.query-concat
    $users->orderByRaw("created " . $order)->get();
}

function case6($c, $name) {
    // ruleid: php.sqli.query-concat
    \mysqli_query($c, "SELECT * FROM users WHERE name = '" . $name . "'");
}

function case7($name) {
    // ok: php.sqli.query-concat
    DB::select("SELECT * FROM users WHERE name = ?", [$name]);
}

function case8($pdo, int $id) {
    // ok: php.sqli.query-concat
    $pdo->query("SELECT * FROM users WHERE id = $id");
}

function case9($pdo, $id) {
    // ok: php.sqli.query-concat
    $pdo->query("SELECT * FROM users WHERE id = " . intval($id));
}

function case10($search, $text) {
    // ok: php.sqli.query-concat
    $search->query("title:" . $text);
}
