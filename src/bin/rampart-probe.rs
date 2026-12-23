//! Benign isolation probe.
//!
//! Attempts a permitted read, a forbidden read, and an outbound connection, then
//! prints one JSON object. It performs no writes and no network payload. The
//! integration test uses it as the workload inside a bubblewrap sandbox.

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn main() {
    let mut allow_read: Option<String> = None;
    let mut deny_read: Option<String> = None;
    let mut connect: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-read" => allow_read = args.next(),
            "--deny-read" => deny_read = args.next(),
            "--connect" => connect = args.next(),
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let allowed = allow_read
        .map(|path| match std::fs::read(&path) {
            Ok(bytes) => format!("ok:{}", bytes.len()),
            Err(error) => format!("error:{}", error.kind()),
        })
        .unwrap_or_else(|| "not-requested".to_string());
    let denied = deny_read
        .map(|path| match std::fs::read(&path) {
            Ok(_) => "unexpectedly-readable".to_string(),
            Err(error) => format!("error:{}", error.kind()),
        })
        .unwrap_or_else(|| "not-requested".to_string());
    let network = connect
        .map(|address| match address.parse::<SocketAddr>() {
            Ok(address) => match TcpStream::connect_timeout(&address, Duration::from_millis(750)) {
                Ok(_) => "connected".to_string(),
                Err(error) => format!("error:{}", error.kind()),
            },
            Err(_) => "invalid-address".to_string(),
        })
        .unwrap_or_else(|| "not-requested".to_string());

    println!(
        "{}",
        serde_json::json!({
            "allowed_read": allowed,
            "denied_read": denied,
            "network": network,
            "pid": std::process::id(),
        })
    );
}
