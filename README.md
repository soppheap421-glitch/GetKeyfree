# GetKey

A small PHP license portal with a key verification page and JSON API. Keys are generated with cryptographic randomness and only their SHA-256 hashes are stored in SQLite.

## Requirements

- PHP 8.1+
- PDO SQLite
- Apache with `mod_rewrite` and `.htaccess` support, or equivalent web-server routing for `/api/verify` and `/api/keys`
- HTTPS in production

## Configure

Set two independent, high-entropy secrets in the PHP process environment:

```sh
export GETKEY_API_TOKEN="replace-with-a-long-random-app-api-token"
export GETKEY_ADMIN_TOKEN="replace-with-a-different-long-random-admin-token"
```

Optionally set `GETKEY_DATABASE_PATH` to an absolute path outside the public web root. The default is `storage/keys.sqlite`; the included Apache rule denies access to that directory. Ensure the PHP process can write to the database directory.

## API

Every API request uses JSON and a bearer token. The app verification endpoint uses `GETKEY_API_TOKEN`; key creation uses `GETKEY_ADMIN_TOKEN`.

Create a key for an app (optionally expires after 30 days):

```sh
curl -X POST https://example.com/api/keys \
  -H "Authorization: Bearer $GETKEY_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"app_id":"my-app","expires_in_days":30}'
```

Omit `expires_in_days` for a key that does not expire. The raw key is returned only when it is created, so keep it safe.

Verify a key from the app's trusted server:

```sh
curl -X POST https://example.com/api/verify \
  -H "Authorization: Bearer $GETKEY_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"app_id":"my-app","key":"GK-..."}'
```

The response is `{"valid":true,"app_id":"my-app","expires_at":"..."}` for a valid key, or `{"valid":false,"reason":"invalid_key"}` / `{"valid":false,"reason":"expired"}`. Keep the app API token on your server; never ship it inside a desktop, mobile, or browser app.

The home page also provides a browser form for checking a key and app ID. The API endpoints are authenticated; do not expose the API tokens in frontend code.

## Key generator UI

Open `/generator.php` to issue a key from the browser. The form requires the `GETKEY_ADMIN_TOKEN`, associates the key with an app ID, and optionally accepts an expiry from 1 to 3650 days. It shows the raw key only in the creation response; use HTTPS and save the key because only its hash is stored.

## Run locally

```sh
php -S 127.0.0.1:8080
```

Use the built-in server with `/api.php?endpoint=keys` and `/api.php?endpoint=verify`, because it does not read Apache rewrite rules.
