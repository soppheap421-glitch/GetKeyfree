<?php
declare(strict_types=1);

final class KeyStore
{
    private PDO $db;

    public function __construct(string $databasePath)
    {
        $directory = dirname($databasePath);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new RuntimeException('Unable to create the key database directory.');
        }

        $this->db = new PDO('sqlite:' . $databasePath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        if (is_file($databasePath)) {
            chmod($databasePath, 0600);
        }
        $this->db->exec(
            'CREATE TABLE IF NOT EXISTS license_keys (
                key_hash TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT
            )'
        );
        $this->db->exec('CREATE INDEX IF NOT EXISTS license_keys_app_id ON license_keys (app_id)');
    }

    public function issue(string $appId, ?int $expiresInDays): array
    {
        $key = 'GK-' . strtoupper(implode('-', str_split(bin2hex(random_bytes(20)), 8)));
        $createdAt = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $expiresAt = $expiresInDays === null
            ? null
            : $createdAt->modify(sprintf('+%d days', $expiresInDays))->format(DATE_ATOM);

        $statement = $this->db->prepare(
            'INSERT INTO license_keys (key_hash, app_id, created_at, expires_at)
             VALUES (:key_hash, :app_id, :created_at, :expires_at)'
        );
        $statement->execute([
            ':key_hash' => hash('sha256', $key),
            ':app_id' => $appId,
            ':created_at' => $createdAt->format(DATE_ATOM),
            ':expires_at' => $expiresAt,
        ]);

        return [
            'key' => $key,
            'app_id' => $appId,
            'created_at' => $createdAt->format(DATE_ATOM),
            'expires_at' => $expiresAt,
        ];
    }

    public function verify(string $key, string $appId): array
    {
        $statement = $this->db->prepare(
            'SELECT app_id, expires_at, revoked_at
             FROM license_keys
             WHERE key_hash = :key_hash'
        );
        $statement->execute([':key_hash' => hash('sha256', strtoupper(trim($key)))]);
        $record = $statement->fetch();

        if (!$record || !hash_equals($record['app_id'], $appId) || $record['revoked_at'] !== null) {
            return ['valid' => false, 'reason' => 'invalid_key'];
        }

        if ($record['expires_at'] !== null && new DateTimeImmutable($record['expires_at']) <= new DateTimeImmutable('now', new DateTimeZone('UTC'))) {
            return ['valid' => false, 'reason' => 'expired'];
        }

        return ['valid' => true, 'app_id' => $record['app_id'], 'expires_at' => $record['expires_at']];
    }
}
