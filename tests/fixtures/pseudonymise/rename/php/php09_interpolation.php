<?php
class FeeNotice
{
    public string $parentName = '';

    public function render(int $balanceDue): string
    {
        return "Dear {$this->parentName}, balance $balanceDue pending";
    }
}
