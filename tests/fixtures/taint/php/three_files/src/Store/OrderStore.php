<?php

namespace Shop\Store;

interface OrderStore
{
    public function find(string $condition, int $page): array;
}
