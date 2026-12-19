<?php
$attendanceLog = [];

function markPresent(string $enrolmentId): int
{
    global $attendanceLog;
    static $markedCount = 0;
    $attendanceLog[] = $enrolmentId;
    return ++$markedCount;
}
