<?php
declare(strict_types=1);

require_once __DIR__ . '/src/KeyStore.php';

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

$appId = '';
$generatedKey = null;
$error = null;

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['action'] ?? '') === 'generate') {
    $appId = is_string($_POST['app_id'] ?? null) ? trim($_POST['app_id']) : '';
    $adminToken = is_string($_POST['admin_token'] ?? null) ? $_POST['admin_token'] : '';
    $expiryInput = is_string($_POST['expires_in_days'] ?? null) ? trim($_POST['expires_in_days']) : '';
    $expectedToken = getenv('GETKEY_ADMIN_TOKEN');

    if ($expectedToken === false || $expectedToken === '') {
        http_response_code(503);
        $error = 'Key generation is not configured on this server.';
    } elseif (!hash_equals($expectedToken, $adminToken)) {
        http_response_code(401);
        $error = 'The admin token is invalid.';
    } elseif (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $appId)) {
        $error = 'Enter a valid app ID using letters, numbers, dots, underscores, or hyphens.';
    } elseif ($expiryInput !== '' && (!ctype_digit($expiryInput) || (int) $expiryInput < 1 || (int) $expiryInput > 3650)) {
        $error = 'Expiry must be a whole number between 1 and 3650 days, or left blank.';
    } else {
        try {
            $databasePath = getenv('GETKEY_DATABASE_PATH') ?: __DIR__ . '/storage/keys.sqlite';
            $generated = (new KeyStore($databasePath))->issue(
                $appId,
                $expiryInput === '' ? null : (int) $expiryInput
            );
            $generatedKey = $generated['key'];
        } catch (Throwable $exception) {
            error_log('GetKey generator error: ' . $exception->getMessage());
            http_response_code(500);
            $error = 'Key generation is temporarily unavailable.';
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
    <title>GetKey — Generate a license key</title>
    <style>
        :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0b1020; color: #eef2ff; }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 28px 18px; background: radial-gradient(ellipse at 50% 0, #263364 0, #0b1020 55%); }
        main { width: min(100%, 520px); }
        .brand { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 24px; font-size: 15px; font-weight: 700; letter-spacing: .04em; }
        .brand-name { display: flex; align-items: center; gap: 12px; }
        .mark { display: grid; place-items: center; width: 40px; height: 40px; border-radius: 12px; color: #0b1020; background: #9af0d2; font-size: 20px; }
        .nav-link { color: #b6f7e1; font-size: 13px; font-weight: 600; letter-spacing: 0; text-decoration: none; }
        .nav-link:hover { text-decoration: underline; }
        .card { padding: clamp(24px, 6vw, 40px); border: 1px solid #29324d; border-radius: 20px; background: rgba(15, 22, 43, .9); box-shadow: 0 24px 80px #0005; }
        .eyebrow { margin: 0 0 10px; color: #9af0d2; font-size: 12px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; }
        h1 { margin: 0; font-size: clamp(28px, 6vw, 36px); letter-spacing: -.04em; }
        .intro { margin: 12px 0 28px; color: #a9b3cb; line-height: 1.6; }
        label { display: block; margin: 18px 0 8px; color: #dce3f7; font-size: 13px; font-weight: 600; }
        input { width: 100%; padding: 14px 15px; border: 1px solid #35405e; border-radius: 10px; outline: none; background: #0b1020; color: #fff; font: inherit; }
        input:focus { border-color: #9af0d2; box-shadow: 0 0 0 3px #9af0d222; }
        button { width: 100%; margin-top: 24px; padding: 14px; border: 0; border-radius: 10px; background: #9af0d2; color: #0b1020; font: inherit; font-weight: 750; cursor: pointer; }
        button:hover { background: #b6f7e1; }
        .hint { margin: 9px 0 0; color: #75809d; font-size: 12px; line-height: 1.5; }
        .message { margin: 22px 0 0; padding: 14px 16px; border-radius: 10px; font-size: 14px; line-height: 1.5; }
        .success { border: 1px solid #236f58; background: #12392e; color: #b6f7e1; }
        .failure { border: 1px solid #7d3b49; background: #3a1c29; color: #ffc2cb; }
        .key-row { display: flex; gap: 8px; margin-top: 12px; }
        .key-row input { flex: 1; min-width: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
        .key-row button { width: auto; margin: 0; padding: 0 18px; }
        footer { margin-top: 18px; color: #75809d; text-align: center; font-size: 12px; }
        @media (max-width: 420px) { .key-row { flex-direction: column; } .key-row button { width: 100%; padding: 14px; } }
    </style>
</head>
<body>
<main>
    <div class="brand">
        <div class="brand-name"><span class="mark" aria-hidden="true">K</span><span>GETKEY</span></div>
        <a class="nav-link" href="/">Verify a key</a>
    </div>
    <section class="card" aria-labelledby="page-title">
        <p class="eyebrow">Admin tool</p>
        <h1 id="page-title">Generate a key</h1>
        <p class="intro">Create an app-specific license key. Your admin token is checked on the server and is never saved or displayed.</p>
        <form method="post" autocomplete="off">
            <input type="hidden" name="action" value="generate">
            <label for="app_id">App ID</label>
            <input id="app_id" name="app_id" type="text" value="<?= htmlspecialchars($appId, ENT_QUOTES, 'UTF-8') ?>" placeholder="my-app" pattern="[A-Za-z0-9._-]{1,64}" maxlength="64" required>
            <label for="expires_in_days">Expires in days <span class="hint">(optional)</span></label>
            <input id="expires_in_days" name="expires_in_days" type="number" min="1" max="3650" step="1" placeholder="Never expires">
            <p class="hint">Leave blank for a key that does not expire. Choose 1–3650 days to set an expiry.</p>
            <label for="admin_token">Admin token</label>
            <input id="admin_token" name="admin_token" type="password" autocomplete="new-password" required>
            <p class="hint">Set this token in the server environment as <code>GETKEY_ADMIN_TOKEN</code>. Use this page over HTTPS.</p>
            <button type="submit">Generate license key</button>
        </form>
        <?php if ($generatedKey !== null): ?>
            <div class="message success" role="status">
                Key generated for <?= htmlspecialchars($appId, ENT_QUOTES, 'UTF-8') ?>. Copy and save it now; the raw key cannot be recovered later.
                <div class="key-row">
                    <input id="generated-key" type="text" value="<?= htmlspecialchars($generatedKey, ENT_QUOTES, 'UTF-8') ?>" readonly aria-label="Generated license key">
                    <button id="copy-key" type="button">Copy key</button>
                </div>
            </div>
        <?php elseif ($error !== null): ?>
            <p class="message failure" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>
    </section>
    <footer>Only the key hash is stored. The raw key is shown once.</footer>
</main>
<?php if ($generatedKey !== null): ?>
<script>
    document.getElementById('copy-key').addEventListener('click', async () => {
        const keyField = document.getElementById('generated-key');
        const copyButton = document.getElementById('copy-key');
        try {
            if (!navigator.clipboard || !window.isSecureContext) {
                throw new Error('Clipboard access requires a secure connection.');
            }
            await navigator.clipboard.writeText(keyField.value);
            copyButton.textContent = 'Copied';
        } catch {
            keyField.focus();
            keyField.select();
            copyButton.textContent = 'Select and copy';
        }
    });
</script>
<?php endif; ?>
</body>
</html>
