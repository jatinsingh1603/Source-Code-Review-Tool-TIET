<?php
// PHP turns an argument into the declared number or refuses the call.
final class Users
{
    public function __construct(private PDO $db)
    {
    }

    public function byId(int $id)
    {
        return $this->db->query("SELECT name FROM users WHERE id = $id");
    }

    public function byIds(?int $first, int ...$others)
    {
        return $this->db->query("SELECT name FROM users WHERE id = $first OR id = $others[0]");
    }

    public function byName(string $name)
    {
        return $this->db->query("SELECT id FROM users WHERE name = '$name'"); // taint: http_param.sql
    }

    public function byEither(int|string $key)
    {
        return $this->db->query("SELECT id FROM users WHERE code = $key"); // taint: http_param.sql
    }
}

$users = new Users(new PDO('sqlite:app.db'));
$users->byId($_GET['id']);
$users->byIds($_GET['id'], $_GET['other']);
$users->byName($_GET['name']);
$users->byEither($_GET['key']);

$options = ['sort' => $_GET['sort'], 'order' => 'asc'];
foreach ($options as $value) {
    system("report --$value"); // taint: http_param.shell
}
