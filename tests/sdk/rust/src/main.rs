use std::env;
use std::process::exit;

use warden::Warden;

fn step(n: u32, ok: bool, what: &str) {
    if !ok {
        println!("step {n} failed: {what}");
        exit(1);
    }
}

fn main() -> Result<(), warden::WardenError> {
    let get = |k: &str| env::var(k).unwrap_or_default();
    let (app_id, public_key, api_url, key) = (get("WARDEN_APP_ID"), get("WARDEN_PUBLIC_KEY"), get("WARDEN_API_URL"), get("WARDEN_KEY"));

    let err = Warden::new(&app_id, &"11".repeat(32), "1.0", &api_url)?.init().unwrap_err();
    step(1, err.message.to_lowercase().contains("signature"), &err.message);

    let mut app = Warden::new(&app_id, &public_key, "1.0", &api_url)?;
    app.hwid = "smoke-hwid-machine-a".into();
    app.init()?;
    step(2, app.session_id.is_some(), "no session");
    step(3, app.license(&key)?.username == key, "username");
    step(4, app.var("motd")? == "hello world", "motd");
    app.set_var("smoke", "42")?;
    step(5, app.get_var("smoke")? == "42", "getvar");
    step(6, app.check(), "check");

    let hex: String = app.file(&get("WARDEN_FILE_ID"))?.iter().map(|b| format!("{b:02x}")).collect();
    step(9, hex == get("WARDEN_FILE_HEX"), "file contents");
    step(10, app.webhook("site", "nuget/index.json", None, "application/json")?.contains("PackageBaseAddress"), "webhook");
    let tag = get("WARDEN_CHAT_TAG");
    app.chat_send("general", &tag)?;
    step(11, app.chat_get("general")?.iter().any(|m| m.message == tag), "chat");
    app.log(&format!("smoke log {tag}"))?;
    step(12, true, "log");
    step(13, app.fetch_online()?.contains(&key), "fetch_online");
    step(14, app.fetch_stats()?.num_keys >= 1, "fetch_stats");
    step(15, !app.check_blacklist(), "check_blacklist");
    step(16, app.tamper("hook", "smoke")?.action == "continue", "tamper");

    let mut other = Warden::new(&app_id, &public_key, "1.0", &api_url)?;
    other.hwid = "smoke-hwid-machine-b".into();
    other.init()?;
    match other.license(&key) {
        Ok(_) => step(7, false, "second machine accepted"),
        Err(e) => step(7, e.message.contains("another machine") || e.message.to_lowercase().contains("mismatch"), &e.message),
    }

    app.logout()?;
    step(8, app.session_id.is_none(), "logout");
    println!("SMOKE OK");
    Ok(())
}
