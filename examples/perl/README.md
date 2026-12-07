# Warden Perl example

1. Open `main.pl` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `perl main.pl` (Perl 5.20+).

`WardenAuth.pm` uses only core modules (HTTP::Tiny, JSON::PP, Digest::SHA, Math::BigInt). Two optional CPAN modules help:

- **CryptX** (`cpanm CryptX`): makes signature checks instant. Without it, a built-in pure-Perl verifier is used, which takes about half a second per request.
- **IO::Socket::SSL** (`cpanm IO::Socket::SSL`): needed for `https://` API URLs, as with any HTTP::Tiny client. Most Perl distributions (Strawberry Perl, most Linux distros) already include it.

To use Warden in your own project, copy `WardenAuth.pm` next to your script and `use lib '.'; use WardenAuth;`.
