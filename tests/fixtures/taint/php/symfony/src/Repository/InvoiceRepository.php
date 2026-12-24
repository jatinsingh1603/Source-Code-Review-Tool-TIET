<?php

namespace App\Repository;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;

class InvoiceRepository
{
    private Connection $db;

    public function __construct(Connection $db, private EntityManagerInterface $manager)
    {
        $this->db = $db;
    }

    public function of(string $owner, int $year): array
    {
        $this->db->fetchAllAssociative("SELECT * FROM invoice WHERE year = $year");
        $this->db->fetchAllAssociative('SELECT * FROM invoice WHERE owner = ?', [$owner]);
        $this->manager->createQueryBuilder()
            ->select('i')
            ->where('i.owner = :owner')
            ->andWhere("i.owner = '$owner'") // taint: http_param.sql
            ->setParameter('owner', $owner);
        return $this->db->fetchAllAssociative("SELECT * FROM invoice WHERE owner = '$owner'"); // taint: http_param.sql
    }
}
