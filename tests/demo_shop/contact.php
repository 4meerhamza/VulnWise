<?php
$name = $_POST['name'];
echo "<p>Thank you, " . $name . "</p>";

$topic = htmlspecialchars($_POST['topic']);
echo "<p>Topic: " . $topic . "</p>";
