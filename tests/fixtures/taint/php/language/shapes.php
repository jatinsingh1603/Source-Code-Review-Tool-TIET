<?php

namespace App;

use PDO;

trait Queries
{
    protected function run(string $sql): array
    {
        return $this->db->query($sql)->fetchAll(); // taint: http_param.sql
    }
}

abstract class Base
{
    use Queries;

    public function __construct(protected PDO $db)
    {
    }

    abstract public function find(string $id): array;
}

final class Orders extends Base
{
    /** @var PDO */
    private $archive;
    private ?int $limit = null;
    private $table;

    public function find(string $id): array
    {
        $rows = $this->run("SELECT * FROM orders WHERE id = '" . $id . "'");
        $this->limit = $_GET['limit'];
        $this->archive->query("SELECT * FROM old LIMIT {$this->limit}");
        $this->table = $_GET['table'];
        $this->archive->query("SELECT * FROM {$this->table}"); // taint: http_param.sql
        return $rows;
    }

    public static function of(PDO $db): self
    {
        return new self($db);
    }
}

enum Status: string
{
    case Open = 'open';
}

function pick(string $kind, string ...$rest): string
{
    [$first, 'last' => $last] = $rest;
    return match ($kind) {
        'a', 'b' => $first,
        default => $last ?: 'none',
    };
}

function clean(array $names): array
{
    return array_map('intval', $names);
}

function show(): void
{
    $orders = Orders::of(new PDO('sqlite::memory:'));
    $orders->find($_GET['id']);
    $text = <<<HTML
        <b>{$_GET['title']}</b>
        HTML;
    echo $text; // taint: http_param.html
    echo pick('a', $_GET['one'], 'x'); // taint: http_param.html
    echo implode(',', clean($_GET['ids']));
    $print = fn (string $value) => print $value; // taint: http_param.html
    $print($_GET['two']);
    array_map(function ($item) {
        echo $item; // taint: http_param.html
    }, $_GET['items']);
    $parts = [];
    array_push($parts, $_GET['three']);
    $parts[] = 'x';
    echo $parts[0]; // taint: http_param.html
    try {
        echo strtoupper(trim($_GET['four'])); // taint: http_param.html
    } catch (\Exception $e) {
        throw $e;
    } finally {
        echo Status::Open->value;
    }
    printf('%05d of %2$d', $_GET['page'], $_GET['pages']);
    printf('%2$s has %1$d', $_GET['count'], 'x');
    printf('%d %s', $_GET['count'], $_GET['name']); // taint: http_param.html
    printf('%1$d %1$s', $_GET['count']); // taint: http_param.html
}
