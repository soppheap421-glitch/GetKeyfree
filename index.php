<?php
declare(strict_types=1);

require_once __DIR__ . '/src/KeyStore.php';

$result = null;
$inputKey = '';
$error = null;

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['action'] ?? '') === 'verify') {
    $inputKey = is_string($_POST['key'] ?? null) ? trim($_POST['key']) : '';
    $appId = is_string($_POST['app_id'] ?? null) ? trim($_POST['app_id']) : '';

    if ($inputKey === '' || !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $appId)) {
        $error = 'Enter a license key and a valid app ID.';
    } else {
        try {
            $databasePath = getenv('GETKEY_DATABASE_PATH') ?: __DIR__ . '/storage/keys.sqlite';
            $result = (new KeyStore($databasePath))->verify($inputKey, $appId);
        } catch (Throwable $exception) {
            error_log('GetKey website error: ' . $exception->getMessage());
            http_response_code(500);
            $error = 'Verification is temporarily unavailable.';
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#0b1020">
    <title>GetKey — License verification</title>
    <style>
        :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0b1020; color: #eef2ff; }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 28px 18px; background: radial-gradient(ellipse at 50% 0, #263364 0, #0b1020 55%); }
        main { width: min(100%, 520px); }
        .brand { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 24px; font-size: 15px; font-weight: 700; letter-spacing: .04em; }
        .brand-name { display: flex; align-items: center; gap: 12px; }
        .nav-link { color: #b6f7e1; font-size: 13px; font-weight: 600; letter-spacing: 0; text-decoration: none; }
        .nav-link:hover { text-decoration: underline; }
        .mark { display: grid; place-items: center; width: 40px; height: 40px; border-radius: 12px; color: #0b1020; background: #9af0d2; font-size: 20px; }
        .card { padding: clamp(24px, 6vw, 40px); border: 1px solid #29324d; border-radius: 20px; background: rgba(15, 22, 43, .9); box-shadow: 0 24px 80px #0005; }
        .eyebrow { margin: 0 0 10px; color: #9af0d2; font-size: 12px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; }
        h1 { margin: 0; font-size: clamp(28px, 6vw, 36px); letter-spacing: -.04em; }
        .intro { margin: 12px 0 28px; color: #a9b3cb; line-height: 1.6; }
        label { display: block; margin: 18px 0 8px; color: #dce3f7; font-size: 13px; font-weight: 600; }
        input { width: 100%; padding: 14px 15px; border: 1px solid #35405e; border-radius: 10px; outline: none; background: #0b1020; color: #fff; font: inherit; }
        input:focus { border-color: #9af0d2; box-shadow: 0 0 0 3px #9af0d222; }
        button { width: 100%; margin-top: 24px; padding: 14px; border: 0; border-radius: 10px; background: #9af0d2; color: #0b1020; font: inherit; font-weight: 750; cursor: pointer; }
        button:hover { background: #b6f7e1; }
        .message { margin: 22px 0 0; padding: 14px 16px; border-radius: 10px; font-size: 14px; line-height: 1.5; }
        .success { border: 1px solid #236f58; background: #12392e; color: #b6f7e1; }
        .failure { border: 1px solid #7d3b49; background: #3a1c29; color: #ffc2cb; }
        footer { margin-top: 18px; color: #75809d; text-align: center; font-size: 12px; }
    </style>
</head>
<body>
<main>
    <div class="brand">
        <div class="brand-name"><span class="mark" aria-hidden="true">K</span><span>GETKEY</span></div>
        <a class="nav-link" href="/generator.php">Generate a key</a>
    </div>
    <section class="card" aria-labelledby="page-title">
        <p class="eyebrow">License portal</p>
        <h1 id="page-title">Verify your key</h1>
        <p class="intro">Check that your GetKey license is active for the app you want to use.</p>
        <form method="post">
            <input type="hidden" name="action" value="verify">
            <label for="key">License key</label>
            <input id="key" name="key" type="text" value="<?= htmlspecialchars($inputKey, ENT_QUOTES, 'UTF-8') ?>" placeholder="GK-XXXX-XXXX-..." autocomplete="off" required>
            <label for="app_id">App ID</label>
            <input id="app_id" name="app_id" type="text" placeholder="my-app" pattern="[A-Za-z0-9._-]{1,64}" required>
            <button type="submit">Verify license</button>
        </form>
        <?php if ($result !== null): ?>
            <?php if ($result['valid']): ?>
                <p class="message success" role="status">Your license is active for <?= htmlspecialchars($result['app_id'], ENT_QUOTES, 'UTF-8') ?>.</p>
            <?php else: ?>
                <p class="message failure" role="status"><?= $result['reason'] === 'expired' ? 'This license has expired.' : 'This key is invalid for that app.' ?></p>
            <?php endif; ?>
        <?php elseif ($error !== null): ?>
            <p class="message failure" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>
    </section>
    <footer>Keys are checked securely and never stored in plain text.</footer>
</main>
</body>
</html>
