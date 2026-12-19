<?php
function admitCard(string $candidateName, int $rollNumber): string
{
    $template = <<<CARD
    Candidate: $candidateName
    Roll: {$rollNumber}
    CARD;
    $footer = <<<'NOTE'
    Bring this card.
    NOTE;
    return $template . $footer;
}
