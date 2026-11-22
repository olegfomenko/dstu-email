//! The server's log: one line per event on standard error, `YYYY-MM-DDTHH:MM:SSZ message`, read
//! with `docker compose logs`. It never carries secrets: no keys, tokens, bodies or headers.

use std::fmt::Arguments;
use std::time::Duration;

/// Writes one log line with the current UTC time.
pub fn write(message: Arguments<'_>) {
    let now = Duration::from_secs(protocol::time::now());
    match der::DateTime::from_unix_duration(now) {
        Ok(t) => eprintln!("{t} {message}"),
        Err(_) => eprintln!("{} {message}", now.as_secs()),
    }
}

/// `log!("format", args…)`: one line through [`write`].
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        $crate::log::write(format_args!($($arg)*))
    };
}
