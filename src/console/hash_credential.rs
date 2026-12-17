use std::io::Read;

use laravel::console::{Console, command};

use crate::services::auth_store::{hash_api_secret, hash_password, validate_password};

/// Generate scrypt password hash or sha256 API secret hash compatible with Providence.
#[command("hash-credential")]
pub async fn hash_credential(
    /// Action: "hash" or "hash-secret".
    action: String,
    /// Password or API secret value (omit or pass "-" with --stdin to read from stdin).
    value: Vec<String>,
    /// Read credential value from standard input instead of command-line arguments.
    #[arg(long)]
    stdin: bool,
    console: &mut Console,
) -> u8 {
    let joined = if stdin || (value.len() == 1 && value[0] == "-") {
        let mut buf = String::new();
        if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
            console.error(format!("Error reading stdin: {err}"));
            return 1;
        }
        buf.trim_end_matches(['\r', '\n']).to_owned()
    } else {
        value.join(" ")
    };
    if joined.is_empty() {
        console.error("Penggunaan:");
        console.error("  cargo run -- hash-credential hash <password-min-6-karakter>");
        console.error("  printf '%s\\n' \"<secret>\" | cargo run -- hash-credential hash --stdin");
        console.error("  cargo run -- hash-credential hash-secret <api-secret>");
        return 1;
    }
    match action.as_str() {
        "hash" => {
            if let Err(err) = validate_password(&joined) {
                console.error(format!("Error: {}", err.message));
                return 1;
            }
            match hash_password(&joined) {
                Ok(h) => {
                    console.line(h);
                    0
                }
                Err(err) => {
                    console.error(format!("Error: {}", err.message));
                    1
                }
            }
        }
        "hash-secret" => match hash_api_secret(&joined) {
            Ok(h) => {
                console.line(h);
                0
            }
            Err(err) => {
                console.error(format!("Error: {}", err.message));
                1
            }
        },
        _ => {
            console.error("Penggunaan:");
            console.error("  cargo run -- hash-credential hash <password-min-6-karakter>");
            console.error("  cargo run -- hash-credential hash-secret <api-secret>");
            1
        }
    }
}
