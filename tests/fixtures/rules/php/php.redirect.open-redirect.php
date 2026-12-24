<?php

function case0() {
    // ruleid: php.redirect.open-redirect
    header("Location: " . $_GET["next"]);
}

function case1() {
    // ruleid: php.redirect.open-redirect
    wp_redirect($_REQUEST["next"]);
}

function case2() {
    // ok: php.redirect.open-redirect
    header("Location: /home");
}

function case3($name) {
    // ok: php.redirect.open-redirect
    header("X-Name: " . $name);
}

function case4($page) {
    // ok: php.redirect.open-redirect
    return redirect($page->getUrl());
}

function case5($request) {
    // ruleid: php.redirect.open-redirect
    return redirect()->to($request->input("next"));
}
