# Warden Rust example

1. Open `src/main.rs` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `cargo run` (Rust 1.71+).

The SDK is one file, `src/warden.rs`. It uses four common crates: `ureq` (HTTP), `serde_json`, `ed25519-dalek` (signature checks) and `sha2`. To use Warden in your own crate, copy `src/warden.rs` in, add `mod warden;` to `main.rs`, and run:

```
cargo add ureq@3 serde_json ed25519-dalek@2 sha2@0.10
```
