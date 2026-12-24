<?php

function case0() {
    // ruleid: php.config.extract-request-data
    extract($_POST);
}

function case1($query) {
    // ruleid: php.config.extract-request-data
    parse_str($query);
}

function case2($query) {
    // ok: php.config.extract-request-data
    parse_str($query, $fields);
}

function case3(array $row) {
    // ok: php.config.extract-request-data
    extract($row);
}
