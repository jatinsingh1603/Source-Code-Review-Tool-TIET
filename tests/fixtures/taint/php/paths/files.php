<?php
function a() {
    $p = realpath('/data/' . $_GET['p']);
    if ($p === false || strpos($p, '/data/') !== 0) {
        die('no');
    }
    readfile($p);
}
function b() {
    $p = realpath('/data/' . $_GET['p']);
    if (!str_starts_with($p, '/data/')) {
        return;
    }
    readfile($p);
}
function c() {
    $p = '/data/' . $_GET['p'];
    if (!str_starts_with($p, '/data/')) {
        return;
    }
    readfile($p); // taint: http_param.path
}
function d() {
    $p = realpath('/data/' . $_GET['p']);
    if (strpos($p, '/data/') === 0) {
        readfile($p);
    }
    if (strpos($p, '/data/') !== false) {
        readfile($p); // taint: http_param.path
    }
}
