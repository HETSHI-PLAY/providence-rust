use std::path::Path;

use laravel::Application;
use laravel::foundation::ApplicationBuilder;

/// Create a fresh application for tests, reading `.env.testing` or `.env` with clean overrides.
pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("AUTH_ENABLED", "false"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("FEATURE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("MAIL_MAILER", "log"),
            ("OTEL_SDK_DISABLED", "true"),
            ("QUEUE_CONNECTION", "sync"),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
        ])
}

pub fn create_with_data_dir(data_dir: &Path, extra_envs: &[(&str, &str)]) -> Application {
    let dir_str = data_dir.to_string_lossy().into_owned();
    let mut builder = configure().with_env("DATA_DIR", dir_str);
    for &(k, v) in extra_envs {
        builder = builder.with_env(k, v);
    }
    builder.create()
}
