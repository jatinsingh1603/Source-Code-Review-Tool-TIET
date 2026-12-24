<?php

function a() {
    // ruleid: php.path.include-request-derived
    return file_get_contents($_GET['f']);
}

function b($name) {
    // ruleid: php.path.include-request-derived
    return file_get_contents("/var/data/" . $name);
}

function c() {
    // ok: php.path.include-request-derived
    return file_get_contents("/var/data/fixed.txt");
}

function case3() {
    // ruleid: php.path.include-request-derived
    include $_GET["page"] . ".php";
}

function case4() {
    // ruleid: php.path.include-request-derived
    require_once($_GET["page"]);
}

function case5() {
    // ok: php.path.include-request-derived
    require __DIR__ . "/config.php";
}

function case6() {
    // ok: php.path.include-request-derived
    include basename($_GET["page"]) . ".php";
}
