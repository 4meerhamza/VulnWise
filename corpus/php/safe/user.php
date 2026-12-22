<?php
$conn = new mysqli("localhost", "app", getenv("DB_PASS"), "shop");
$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
$stmt->bind_param("i", $_GET['id']);
$stmt->execute();

$id = (int) $_GET['id'];
$rows = mysqli_query($conn, "SELECT * FROM items WHERE id = " . $id);

echo "<h1>Hello " . htmlspecialchars($_GET['name']) . "</h1>";

system("ping -c 1 " . escapeshellarg($_POST['host']));

$pages = ['home' => 'home.php', 'help' => 'help.php'];
$page = $pages[$_GET['page'] ?? 'home'] ?? 'home.php';
include 'pages/header.php';

$prefs = json_decode($_COOKIE['prefs'], true);
$data = file_get_contents("/var/data/" . basename($_GET['file']));
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
$token = bin2hex(random_bytes(32));
