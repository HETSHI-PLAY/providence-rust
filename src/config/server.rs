use laravel::config::server::Server;
use laravel::config::{self, Env};

#[config::section]
fn server(env: &Env) -> Server {
    let mut cfg = Server::from_env(env);
    if env.get::<String>("SERVER_HOST").is_none()
        && let Some(host) = env.get::<String>("HOST").filter(|s| !s.trim().is_empty())
    {
        cfg.host = host.trim().to_owned();
    } else if env.get::<String>("SERVER_HOST").is_none() && cfg.host == "127.0.0.1" {
        cfg.host = "0.0.0.0".to_owned();
    }

    if env.get::<String>("SERVER_PORT").is_none()
        && let Some(port) = env.get::<u16>("PORT").filter(|&p| p > 0)
    {
        cfg.port = port;
    } else if env.get::<String>("SERVER_PORT").is_none() && cfg.port == 8000 {
        cfg.port = 8788;
    }

    cfg
}
