<?php
class Products {
    private $db;

    public function __construct(PDO $db) {
        $this->db = $db;
    }

    public function search($term, $order) {
        if (!in_array($order, ['name', 'price'], true)) {
            $order = 'name';
        }
        $stmt = $this->db->prepare("SELECT * FROM products WHERE name LIKE ? ORDER BY $order");
        $stmt->execute(["%$term%"]);
        return $stmt->fetchAll();
    }
}

function show($text) {
    echo "<p>" . htmlspecialchars($text, ENT_QUOTES) . "</p>";
}
