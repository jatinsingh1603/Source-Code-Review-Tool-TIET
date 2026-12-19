<?php
class ProfileCard
{
    public string $hostelRoom = '';

    public function field(string $propertyName): string
    {
        return $this->$propertyName;
    }
}
