# Warden PHP example

1. Open `main.php` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `php main.php` (PHP 8.1+).

There are no dependencies. `Warden.php` checks signatures with `ext-sodium` when it's loaded, otherwise with a built-in verifier on GMP or bcmath, so it runs on a stock PHP install. HTTPS API URLs need `ext-openssl` (or `ext-curl`): on Windows, add `extension=openssl` to `php.ini`.

To use Warden in your own project, copy `Warden.php` in and `require_once` it. In a web app, keep `$app->sessionId` in `$_SESSION` so each page load reuses the same Warden session instead of calling `init()` again.
