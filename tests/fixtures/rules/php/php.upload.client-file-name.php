<?php

function case0() {
    // ruleid: php.upload.client-file-name
    move_uploaded_file($_FILES["f"]["tmp_name"], "uploads/" . $_FILES["f"]["name"]);
}

function case1($id) {
    // ok: php.upload.client-file-name
    move_uploaded_file($_FILES["f"]["tmp_name"], "/srv/uploads/" . $id . ".png");
}
