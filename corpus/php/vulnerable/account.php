<?php
$db_password = "Autumn#2025db"; // EXPECT: secret

function save_password($password) {
    $hash = md5($password); // EXPECT: crypto
    return $hash;
}

function reset_token() {
    $token = md5(mt_rand()); // EXPECT: random
    return $token;
}

function fetch_page() {
    $url = $_GET['url'];
    $ch = curl_init($url); // EXPECT: ssrf
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // EXPECT: tls
    return curl_exec($ch);
}

function save_upload() {
    move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name']); // EXPECT: upload
}
