<?php
// A synthetic sample: a request parameter concatenated into a query.
$term = $_GET['term'];
$link = mysqli_connect('localhost', 'reader', 'not-a-real-password', 'catalogue');
$result = mysqli_query($link, "SELECT title FROM books WHERE title LIKE '%" . $term . "%'");
