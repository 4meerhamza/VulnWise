<?php
class Products {
    private $db;

    public function __construct(PDO $db) {
        $this->db = $db;
    }

    public function search($term, $order = 'name') {
        $sql = "SELECT * FROM products WHERE name LIKE '%$term%'";
        $sql .= " ORDER BY {$order}";
        return $this->db->query($sql)->fetchAll(); // EXPECT: sqli
    }
}

function show($text) {
    echo "<p>" . $text . "</p>"; // EXPECT: xss
}

function thumbnail($name, $size) {
    shell_exec("convert uploads/$name -resize $size thumbs/$name"); // EXPECT: cmdi
}
