<?php
declare(strict_types=1);

require_once __DIR__ . '/src/KeyStore.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function respond(int $status, array $body): never
{
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function authorized(string $environmentVariable): bool
{
    $expected = getenv($environmentVariable);
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';

    if (!$expected || !preg_match('/^Bearer\s+(.+)$/i', $header, $matches)) {
        return false;
    }

    return hash_equals($expected, trim($matches[1]));
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(405, ['error' => 'method_not_allowed']);
}

$endpoint = $_GET['endpoint'] ?? '';
$authVariable = match ($endpoint) {
    'verify' => 'GETKEY_API_TOKEN',
    'keys' => 'GETKEY_ADMIN_TOKEN',
    default => null,
};

if ($authVariable === null) {
    respond(404, ['error' => 'not_found']);
}

if (!getenv($authVariable)) {
    respond(503, ['error' => 'server_not_configured']);
}

if (!authorized($authVariable)) {
    respond(401, ['error' => 'unauthorized']);
}

if (stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== 0) {
    respond(415, ['error' => 'content_type_must_be_application_json']);
}

try {
    $input = json_decode(file_get_contents('php://input') ?: '', true, 512, JSON_THROW_ON_ERROR);
} catch (JsonException) {
    respond(400, ['error' => 'invalid_json']);
}

if (!is_array($input)) {
    respond(400, ['error' => 'invalid_request']);
}

try {
    $databasePath = getenv('GETKEY_DATABASE_PATH') ?: __DIR__ . '/storage/keys.sqlite';
    $store = new KeyStore($databasePath);

    if ($endpoint === 'verify') {
        $key = $input['key'] ?? null;
        $appId = $input['app_id'] ?? null;
        if (!is_string($key) || !is_string($appId) || !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $appId)) {
            respond(400, ['error' => 'key_and_valid_app_id_are_required']);
        }

        $result = $store->verify($key, $appId);
        respond(200, $result);
    }

    $appId = $input['app_id'] ?? null;
    $expiresInDays = $input['expires_in_days'] ?? null;
    if (!is_string($appId) || !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $appId)) {
        respond(400, ['error' => 'valid_app_id_is_required']);
    }
    if ($expiresInDays !== null && (!is_int($expiresInDays) || $expiresInDays < 1 || $expiresInDays > 3650)) {
        respond(400, ['error' => 'expires_in_days_must_be_between_1_and_3650']);
    }

    respond(201, $store->issue($appId, $expiresInDays));
} catch (Throwable $exception) {
    error_log('GetKey API error: ' . $exception->getMessage());
    respond(500, ['error' => 'internal_error']);
}
