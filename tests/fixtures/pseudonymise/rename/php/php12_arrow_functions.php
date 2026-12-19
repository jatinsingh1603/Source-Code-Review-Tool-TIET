<?php
function scaledMarks(array $rawMarks, float $moderation): array
{
    $bonusMarks = 2;
    return array_map(fn($rawMark) => $rawMark * $moderation + $bonusMarks, $rawMarks);
}
