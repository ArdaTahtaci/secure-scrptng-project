<?php
require 'db.php';
require 'mailer.php';

function start_password_reset(PDO $db, string $email): void
{
    $stmt = $db->prepare('SELECT id FROM users WHERE email = ?');
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    if (!$user) {
        return;
    }

    $token = md5($email . time());
    $expires = date('Y-m-d H:i:s', time() + 3600);

    $db->prepare('INSERT INTO password_resets (user_id, token, expires_at) VALUES (?, ?, ?)')
       ->execute([$user['id'], $token, $expires]);

    send_mail($email, 'Password reset',
        "Reset your password: https://shop.example/reset?token=$token");
}
