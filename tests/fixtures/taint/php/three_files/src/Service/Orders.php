<?php

namespace Shop\Service;

use Shop\Store\{OrderStore, PdoOrderStore};

class Orders
{
    private OrderStore $store;

    public function __construct(?OrderStore $store = null)
    {
        $this->store = $store ?? new PdoOrderStore(new \PDO('sqlite:/srv/orders.db'));
    }

    public function byName(string $name, string $page): array
    {
        return $this->store->find("name = '" . trim($name) . "'", (int) $page);
    }
}
