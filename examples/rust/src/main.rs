// Warden Rust example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  cargo run

mod warden;

use std::io::{self, BufRead, Write};

use warden::{Warden, WardenError};

// ---- Application credentials (replace with the values from your dashboard) ----
const APP_ID: &str = "YOUR_APP_ID";
const PUBLIC_KEY: &str = "YOUR_PUBLIC_KEY";
const VERSION: &str = "1.0";
const API_URL: &str = "https://wardenauth.dev/api/v1";
// -------------------------------------------------------------------------------

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).ok();
    line.trim().to_string()
}

fn fmt_time(ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    // UTC, to keep the example dependency-free.
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

// Howard Hinnant's days-to-date algorithm.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn run() -> Result<(), WardenError> {
    let mut app = Warden::new(APP_ID, PUBLIC_KEY, VERSION, API_URL)?;

    println!("Connecting...");
    app.init()?;
    println!("Connected.\n");

    println!("[1] Login");
    println!("[2] Register");
    println!("[3] Upgrade (add a key to an account)");
    println!("[4] License key only");
    let user = match ask("\nChoose an option: ").as_str() {
        "1" => app.login(&ask("Username: "), &ask("Password: "))?,
        "2" => app.register(&ask("Username: "), &ask("Password: "), &ask("License key: "), None)?,
        "3" => {
            app.upgrade(&ask("Username: "), &ask("License key: "))?;
            println!("Upgraded. Log in to use the new subscription.");
            return Ok(());
        }
        "4" => app.license(&ask("License key: "))?,
        _ => {
            println!("Unknown option.");
            return Ok(());
        }
    };

    println!("\nLogged in as {}", user.username);
    println!("  IP address:   {}", user.ip);
    println!("  Created:      {}", fmt_time(user.create_date));
    println!("  Last login:   {}", fmt_time(user.last_login));
    println!("  Subscriptions:");
    for sub in &user.subscriptions {
        println!("    - {} (level {}), expires {}", sub.name, sub.level, fmt_time(sub.expiry));
    }

    // Your application code goes here. For example, read a server-side variable:
    //   let motd = app.var("motd")?;

    println!("\nSession valid: {}", app.check());
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        println!("\nError: {e}");
    }
    ask("\nPress Enter to exit...");
}
