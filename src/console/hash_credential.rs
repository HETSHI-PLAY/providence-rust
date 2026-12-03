use laravel::console::{Console, command};

use crate::services::auth_store::{hash_api_secret, hash_password, validate_password};

/// Generate scrypt password hash or sha256 API secret hash compatible with Providence.
#[command("hash-credential")]
pub async fn hash_credential(
    /// Action: "hash" or "hash-secret".
    action: String,
    /// Password or API secret value.
    #[arg(required = true)]
    value: Vec<String>,
    console: &mut Console,
) -> u8 {
    let joined = value.join(" ");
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
