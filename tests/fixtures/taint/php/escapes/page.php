<?php
function clean($text) {
    return str_replace(['&', '<', '"'], ['&amp;', '&lt;', '&quot;'], $text);
}
function table($text) {
    return strtr($text, ['&' => '&amp;', '<' => '&lt;', '"' => '&quot;']);
}
echo '<h1>' . clean($_GET['name']) . '</h1>';
echo '<h1>' . table($_GET['name']) . '</h1>';
echo '<h1>' . preg_replace('/[<>"]/', '', $_GET['name']) . '</h1>';
echo '<h1>' . preg_replace('/[<>"]/', '', $_GET['name'], 1) . '</h1>'; // taint: http_param.html
echo '<h1>' . str_replace('<', '', $_GET['name']) . '</h1>'; // taint: http_param.html
