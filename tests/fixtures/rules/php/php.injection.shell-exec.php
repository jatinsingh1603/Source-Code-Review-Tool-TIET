<?php

function a($host) {
    // ruleid: php.injection.shell-exec
    return shell_exec("ping -c1 " . $host);
}

function b() {
    // ruleid: php.injection.shell-exec
    return system($_GET['cmd']);
}

function c() {
    // ok: php.injection.shell-exec
    return shell_exec("uptime");
}

function case3($host) {
    // ruleid: php.injection.shell-exec
    $out = `ping -c1 $host`;
}

function case4($host, $pipes) {
    // ruleid: php.injection.shell-exec
    proc_open("ping " . $host, [], $pipes);
}

function case5($host) {
    // ruleid: php.injection.shell-exec
    \exec("ping " . $host);
}

function case6($host) {
    // ok: php.injection.shell-exec
    exec("ping " . escapeshellarg($host));
}

function case7() {
    // ok: php.injection.shell-exec
    $out = `uptime`;
}
