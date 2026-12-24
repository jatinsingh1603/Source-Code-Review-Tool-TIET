<?php

function case0() {
    // ruleid: php.xss.echo-request-data
    echo "<b>" . $_GET["name"] . "</b>";
}

function case1() {
    $name = $_POST["name"];
    // ruleid: php.xss.echo-request-data
    echo $name;
}

function case2() {
    // ruleid: php.xss.echo-request-data
    print "Hello $_GET[name]";
}

function case3() {
    // ok: php.xss.echo-request-data
    echo htmlspecialchars($_GET["name"], ENT_QUOTES);
}

function case4() {
    // ok: php.xss.echo-request-data
    echo (int) $_GET["page"];
}

function case5($title) {
    // ok: php.xss.echo-request-data
    echo $title;
}
