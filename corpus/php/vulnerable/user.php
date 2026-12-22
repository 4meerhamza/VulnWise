<?php
$conn = mysqli_connect("localhost", "app", getenv("DB_PASS"), "shop");
$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = " . $id;
$result = mysqli_query($conn, $sql); // EXPECT: sqli

echo "<h1>Hello " . $_GET['name'] . "</h1>"; // EXPECT: xss

$host = $_POST['host'];
system("ping -c 1 " . $host); // EXPECT: cmdi

include $_GET['page']; // EXPECT: fileinc

$prefs = unserialize($_COOKIE['prefs']); // EXPECT: deser

$data = file_get_contents("/var/data/" . $_GET['file']); // EXPECT: path

header("Location: " . $_GET['next']); // EXPECT: redirect
