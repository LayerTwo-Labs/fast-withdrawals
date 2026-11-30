//! Alerts the services raise themselves. A deployment forwards every log
//! entry with an `alert` field, and alerts when the heartbeat stops; what is
//! worth alerting on is decided here, in the code, and tested with it.
//!
//! Needs an `alerts` table in the service's database (see its migrations).

use sqlx::PgPool;

/// Opens alert `key` with `message`, or resolves it when `message` is `None`.
/// Logs only when that changes, so a condition checked every tick alerts once
/// and resolves once. Failures are logged, not returned: alerting must never
/// stop the work it reports on.
pub async fn set(db: &PgPool, key: &str, message: Option<String>) {
    if let Err(err) = try_set(db, key, message).await {
        tracing::warn!(alert_key = key, "update alert: {err}");
    }
}

async fn try_set(db: &PgPool, key: &str, message: Option<String>) -> Result<(), sqlx::Error> {
    match message {
        Some(message) => {
            let opened = sqlx::query(
                "INSERT INTO alerts (key, message) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
            )
            .bind(key)
            .bind(&message)
            .execute(db)
            .await?
            .rows_affected()
                == 1;
            if opened {
                tracing::error!(alert = "open", alert_key = key, "{message}");
            }
        }
        None => {
            // What was wrong and for how long, so the resolution says more
            // than the key.
            let resolved: Option<(String, i64)> = sqlx::query_as(
                "DELETE FROM alerts WHERE key = $1 \
                 RETURNING message, EXTRACT(EPOCH FROM now() - opened_at)::BIGINT",
            )
            .bind(key)
            .fetch_optional(db)
            .await?;
            if let Some((message, seconds)) = resolved {
                tracing::info!(
                    alert = "resolved",
                    alert_key = key,
                    open_seconds = seconds,
                    "Resolved after {}. It was: {message}",
                    duration(seconds)
                );
            }
        }
    }
    Ok(())
}

/// How long an alert was open, to the minute: `45s`, `3m`, `2h 5m`, `3d 4h`.
fn duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3_600 % 24, seconds / 60 % 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// Logged after every successful tick. Deployments alert when it stops.
pub fn heartbeat() {
    tracing::info!(heartbeat = true, "tick done");
}

/// Logs to stdout, filtered by `RUST_LOG` (default `info`). With
/// `LOG_FORMAT=json`, one JSON object per line for Cloud Logging and
/// CloudWatch Logs, which make each line's fields queryable (alerts forward
/// on the `alert` field).
pub fn init_logs() {
    use tracing_subscriber::fmt::format;
    let logs = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
    );
    if std::env::var("LOG_FORMAT").as_deref() == Ok("json") {
        logs.json()
            .event_format(WithSeverity(format().json().flatten_event(true)))
            .init();
    } else {
        logs.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
            .init();
    }
}

/// Adds Cloud Logging's `severity` to each JSON line. Without it Cloud
/// Logging files every line at the default severity, whatever its `level`,
/// so warnings and errors can't be told apart by severity.
pub struct WithSeverity<F>(pub F);

impl<S, N, F> tracing_subscriber::fmt::FormatEvent<S, N> for WithSeverity<F>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
    F: tracing_subscriber::fmt::FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut line = String::new();
        self.0.format_event(
            ctx,
            tracing_subscriber::fmt::format::Writer::new(&mut line),
            event,
        )?;
        let severity = match *event.metadata().level() {
            tracing::Level::ERROR => "ERROR",
            tracing::Level::WARN => "WARNING",
            tracing::Level::INFO => "INFO",
            tracing::Level::DEBUG | tracing::Level::TRACE => "DEBUG",
        };
        match line.strip_prefix('{') {
            Some(rest) => write!(writer, "{{\"severity\":\"{severity}\",{rest}"),
            None => writer.write_str(&line),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use super::{WithSeverity, duration};

    #[test]
    fn durations() {
        let cases = [
            (0, "0s"),
            (45, "45s"),
            (180, "3m"),
            (3_600, "1h"),
            (7_500, "2h 5m"),
            (86_400 * 24 + 3_600 * 4 + 59, "24d 4h"),
            (-5, "0s"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(duration(seconds), expected, "{seconds}s");
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_lines_carry_severity() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .event_format(WithSeverity(
                tracing_subscriber::fmt::format().json().flatten_event(true),
            ))
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(alert = "open", alert_key = "k", "broken");
            tracing::warn!("slow");
            tracing::info!(heartbeat = true, "tick done");
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let severities: Vec<_> = lines.iter().map(|l| l["severity"].clone()).collect();
        assert_eq!(severities, ["ERROR", "WARNING", "INFO"]);
        // The fields alerts and the heartbeat rely on are still top level.
        assert_eq!(lines[0]["alert"], "open");
        assert_eq!(lines[0]["alert_key"], "k");
        assert_eq!(lines[0]["message"], "broken");
        assert_eq!(lines[2]["heartbeat"], true);
    }
}
