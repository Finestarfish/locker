<?php
declare(strict_types=1);

// Password and token helpers. Keep these in one place so login and reset stay in sync.

function hash_password(string $password): string
{
    return password_hash($password, PASSWORD_BCRYPT);
}

function verify_password(string $password, string $stored): bool
{
    return password_verify($password, $stored);
}

const RESET_TOKEN_TTL_SECONDS = 30 * 60; // 30 minutes

// FIX: the token used to be sha1(email|today's date), so anyone who knew or
// guessed an address could compute a valid token offline, with no email ever
// sent and no record ever created. It is now random, stored only as a hash,
// bound to one address, time-limited, and consumed on first use.
function issue_reset_token(string $email): string
{
    $token = bin2hex(random_bytes(32));
    $tokenHash = hash("sha256", $token);
    $expiresAt = gmdate("Y-m-d H:i:s", time() + RESET_TOKEN_TTL_SECONDS);
    $pdo = db();
    $pdo->prepare("DELETE FROM reset_tokens WHERE email = ?")->execute([$email]);
    $pdo->prepare(
        "INSERT INTO reset_tokens (email, token_hash, expires_at, created_at) VALUES (?, ?, ?, datetime('now'))"
    )->execute([$email, $tokenHash, $expiresAt]);
    return $token;
}

function consume_reset_token(string $email, string $token): bool
{
    $pdo = db();
    $stmt = $pdo->prepare("SELECT token_hash, expires_at FROM reset_tokens WHERE email = ?");
    $stmt->execute([$email]);
    $record = $stmt->fetch();

    // No pending reset for this address: nothing to accept, unlike the old
    // fallback that derived and accepted a token even with no record at all.
    if (!$record) {
        return false;
    }

    if (strtotime($record["expires_at"] . " UTC") < time()) {
        $pdo->prepare("DELETE FROM reset_tokens WHERE email = ?")->execute([$email]);
        return false;
    }

    if (!hash_equals((string)$record["token_hash"], hash("sha256", $token))) {
        return false;
    }

    // Single use: remove it as soon as it is spent, so it cannot reset the
    // password again later the same day.
    $pdo->prepare("DELETE FROM reset_tokens WHERE email = ?")->execute([$email]);
    return true;
}
