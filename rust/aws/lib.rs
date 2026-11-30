//! AWS glue the services share: the SDK configuration, and Postgres logins
//! with RDS IAM auth tokens, which on Google Cloud the Cloud SQL Auth Proxy
//! provides.

pub mod rds;

use std::time::Duration;

/// The SDK configuration: region and credentials from the environment, eg.
/// the ECS task role. TLS is rustls with ring, like the rest of the
/// workspace, rather than the SDK's default aws-lc.
///
/// The SDK's only default timeout is for connecting, and the wallet signs
/// while holding the payout lock: a response that never comes would stall
/// every payout. So each attempt, and each call with its retries, is bounded.
pub async fn sdk_config() -> aws_config::SdkConfig {
    use aws_config::timeout::TimeoutConfig;
    use aws_smithy_http_client::tls::{Provider, rustls_provider::CryptoMode};
    let http = aws_smithy_http_client::Builder::new()
        .tls_provider(Provider::Rustls(CryptoMode::Ring))
        .build_https();
    let timeouts = TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(3))
        .operation_attempt_timeout(Duration::from_secs(10))
        .operation_timeout(Duration::from_secs(30))
        .build();
    aws_config::defaults(aws_config::BehaviorVersion::latest())
        .http_client(http)
        .timeout_config(timeouts)
        .load()
        .await
}
