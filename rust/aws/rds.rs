//! Postgres logins with RDS IAM auth tokens: a SigV4-presigned
//! `rds-db:connect` request, valid for 15 minutes, used as the password. RDS
//! checks a token only at login, so open connections outlive it; the pool
//! gets a fresh one well before the last expires.

use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use aws_credential_types::provider::{ProvideCredentials as _, SharedCredentialsProvider};
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign},
    sign::v4,
};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};

/// How long a token is valid: RDS's maximum.
const TOKEN_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// How often the pool gets a new one. Leaves two more tries before the
/// current one expires.
const REFRESH_EVERY: Duration = Duration::from_secs(5 * 60);

/// What a token is for: the database's endpoint, as RDS names it, and the
/// IAM database user.
#[derive(Clone, Debug)]
struct Login {
    host: String,
    port: u16,
    user: String,
    region: String,
}

/// The token for `login` with `credentials`, signed at `time`.
fn token(
    login: &Login,
    credentials: aws_credential_types::Credentials,
    time: SystemTime,
) -> anyhow::Result<String> {
    let identity = credentials.into();
    let mut settings = SigningSettings::default();
    settings.expires_in = Some(TOKEN_LIFETIME);
    settings.signature_location = SignatureLocation::QueryParams;
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(&login.region)
        .name("rds-db")
        .time(time)
        .settings(settings)
        .build()?
        .into();
    let url = format!(
        "https://{}:{}/?Action=connect&DBUser={}",
        login.host,
        login.port,
        query_escape(&login.user)
    );
    let request = SignableRequest::new("GET", &url, std::iter::empty(), SignableBody::Bytes(&[]))?;
    let (instructions, _) = sign(request, &params)?.into_parts();
    let mut request = http::Request::builder().uri(&url).body(())?;
    instructions.apply_to_request_http1x(&mut request);
    // The token is the presigned URL without its scheme.
    let signed = request.uri().to_string();
    Ok(signed
        .strip_prefix("https://")
        .context("signed URL lost its scheme")?
        .to_owned())
}

/// Percent-encodes everything but RFC 3986's unreserved characters, as
/// SigV4's canonical query string does.
fn query_escape(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

struct Tokens {
    login: Login,
    credentials: SharedCredentialsProvider,
}

impl Tokens {
    async fn token(&self) -> anyhow::Result<String> {
        let credentials = self
            .credentials
            .provide_credentials()
            .await
            .context("AWS credentials")?;
        token(&self.login, credentials, SystemTime::now())
    }
}

/// Connects with `pool` and `options`, logging in as the URL's user with
/// IAM auth tokens rather than a password, and keeps the pool's token fresh
/// for as long as it's open. TLS is required: RDS refuses IAM logins
/// without it, and the token mustn't go to anyone else.
pub async fn connect(pool: PgPoolOptions, options: PgConnectOptions) -> anyhow::Result<PgPool> {
    anyhow::ensure!(
        matches!(
            options.get_ssl_mode(),
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull
        ),
        "RDS IAM auth needs TLS: sslmode=verify-full with the RDS CA (DATABASE_CA_PEM)"
    );
    let config = crate::sdk_config().await;
    let tokens = Tokens {
        login: Login {
            host: options.get_host().to_owned(),
            port: options.get_port(),
            user: options.get_username().to_owned(),
            region: config
                .region()
                .context("no AWS region (AWS_REGION)")?
                .to_string(),
        },
        credentials: config
            .credentials_provider()
            .context("no AWS credentials provider")?,
    };
    let token = tokens.token().await?;
    let pool = pool.connect_with(options.clone().password(&token)).await?;
    let refreshed = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REFRESH_EVERY);
        interval.tick().await; // The first tick is now.
        loop {
            interval.tick().await;
            if refreshed.is_closed() {
                return;
            }
            match tokens.token().await {
                Ok(token) => refreshed.set_connect_options(options.clone().password(&token)),
                // The current token is still good for another try or two.
                Err(err) => tracing::warn!("renew the RDS auth token: {err:#}"),
            }
        }
    });
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The token botocore's `generate_db_auth_token` makes for the same
    /// inputs (`aws/scripts/rds_token_vector.py`).
    #[test]
    fn token_matches_botocore() {
        let login = Login {
            host: "prod-instance.us-east-1.rds.amazonaws.com".to_owned(),
            port: 5432,
            user: "fastwithdraw-api".to_owned(),
            region: "us-east-1".to_owned(),
        };
        let credentials = aws_credential_types::Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
            "test",
        );
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600); // 2026-01-01
        assert_eq!(
            token(&login, credentials, time).unwrap(),
            include_str!("testdata/rds_token.txt").trim()
        );
    }

    #[test]
    fn escapes_like_sigv4() {
        assert_eq!(query_escape("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(query_escape("user@x/y z"), "user%40x%2Fy%20z");
    }
}
