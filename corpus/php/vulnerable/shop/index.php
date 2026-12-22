<?php
require 'lib.php';
$pdo = new PDO('mysql:host=localhost;dbname=shop', 'shop', 'T4ble!lamp'); // EXPECT: secret
$products = new Products($pdo);
$rows = $products->search($_GET['q'] ?? '', $_GET['order'] ?? 'name');
show($_POST['comment']);
thumbnail($_FILES['photo']['name'], '200x200');

foreach ($rows as $row) {
    echo '<li>' . $row['title'] . '</li>'; // EXPECT: xss
}
if (strpos($_GET['back'], '/') === 0) {
    header('Location: ' . $_GET['back']); // EXPECT: redirect
}
$id = mysqli_real_escape_string($conn, $_GET['id']);
$sql = sprintf("SELECT * FROM logs WHERE day = '%s'", $_GET['day']);
mysqli_query($conn, $sql); // EXPECT: sqli
setcookie('session_token', bin2hex(random_bytes(16))); // EXPECT: cookie
?>
<input value="<?= $_GET["q"] ?>"> <?php // EXPECT: xss ?>
