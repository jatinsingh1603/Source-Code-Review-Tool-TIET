<?php
class LabRegister
{
    private array $bookedSlots = [];

    public function __construct(private string $labCode)
    {
    }

    public function __get(string $slotName)
    {
        return $this->bookedSlots[$slotName] ?? $this->labCode;
    }

    public function __toString(): string
    {
        return $this->labCode;
    }
}
