<?php

function case0($c) {
    // ruleid: php.crypto.tls-verify-disabled
    curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);
}

function case1($c) {
    // ruleid: php.crypto.tls-verify-disabled
    curl_setopt_array($c, [CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_TIMEOUT => 5]);
}

function case2() {
    // ruleid: php.crypto.tls-verify-disabled
    $client = new Client(['timeout' => 5, 'verify' => false]);
}

function case3($c) {
    // ok: php.crypto.tls-verify-disabled
    curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);
}

function case4() {
    // ok: php.crypto.tls-verify-disabled
    $client = new Client(['timeout' => 5]);
}
