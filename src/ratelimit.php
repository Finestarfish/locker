<?php
declare(strict_types=1);

// A small per-IP limiter for the endpoints that let someone test a guess
// (password, or now a reset token). Backed by SQLite rather than a static
// variable, because PHP's built-in server (and most real deployments) does
// not keep process state between requests.

function client_ip(): string
{
    return (string)($_SERVER["REMOTE_ADDR"] ?? "0.0.0.0");
}

function rate_limit_ok(string $action, string $ip, int $maxAttempts = 10, int $windowSeconds = 900): bool
{
    $bucket = $action . ":" . $ip;
    $now = time();
    $pdo = db();

    $stmt = $pdo->prepare("SELECT window_start, count FROM rate_limits WHERE bucket = ?");
    $stmt->execute([$bucket]);
    $record = $stmt->fetch();

    if (!$record || (int)$record["window_start"] < $now - $windowSeconds) {
        $pdo->prepare(
            "INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
             ON CONFLICT(bucket) DO UPDATE SET window_start = excluded.window_start, count = 1"
        )->execute([$bucket, $now]);
        return true;
    }

    if ((int)$record["count"] >= $maxAttempts) {
        return false;
    }

    $pdo->prepare("UPDATE rate_limits SET count = count + 1 WHERE bucket = ?")->execute([$bucket]);
    return true;
}
