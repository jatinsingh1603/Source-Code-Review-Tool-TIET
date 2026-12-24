<?php

namespace Shop\Store;

final class PdoOrderStore implements OrderStore
{
    private $pdo;

    public function __construct(\PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    public function find(string $condition, int $page): array
    {
        $sql = "SELECT * FROM orders WHERE $condition LIMIT 20 OFFSET $page";
        return $this->pdo->query($sql)->fetchAll(); // taint: http_param.sql
    }
}
