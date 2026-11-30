use clap::Parser as _;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    fastwithdraw_alerts::init_logs();
    fastwithdraw_wallet::run(fastwithdraw_wallet::Config::parse()).await
}
