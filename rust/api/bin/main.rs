use clap::Parser as _;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    fastwithdraw_alerts::init_logs();
    fastwithdraw_api::run(fastwithdraw_api::Config::parse()).await
}
