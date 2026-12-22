<?php
require 'lib.php';
$pdo = new PDO('mysql:host=localhost;dbname=shop', 'shop', getenv('DB_PASSWORD'));
$products = new Products($pdo);
$rows = $products->search($_GET['q'] ?? '', $_GET['order'] ?? 'name');
show($_POST['comment']);

foreach ($rows as $row) {
    echo '<li>' . htmlspecialchars($row['title']) . ' ' . $row['price'] . '</li>';
}
if (!ctype_digit($_GET['page'])) {
    exit('bad page');
}
$pdo->query("SELECT * FROM logs LIMIT 10 OFFSET " . $_GET['page']);
$sql = sprintf("SELECT * FROM logs WHERE id = %d", $_GET['log']);
mysqli_query($conn, $sql);
$name = preg_replace('/[^a-z0-9]/', '', $_GET['template']);
include "templates/$name.php";
$host = parse_url($_GET['feed'], PHP_URL_HOST);
if ($host !== 'feeds.example.com') {
    die('no');
}
$ch = curl_init($_GET['feed']);
setcookie('session_token', bin2hex(random_bytes(16)), ['httponly' => true, 'secure' => true]);
header('Location: /shop.php?id=' . $_GET['id']);
?>
<input value="<?= htmlspecialchars($_GET['q']) ?>">
