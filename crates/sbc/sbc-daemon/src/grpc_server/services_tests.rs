//! The services that [`GrpcServer::run`] serves, whatever the build features.

use std::time::Duration;

use sbc_grpc_api::sbc::PublishTrunkStatusRequest;
use sbc_grpc_api::sbc::trunk_status_publish_service_client::TrunkStatusPublishServiceClient;
use tonic::transport::{Channel, Endpoint};
use uc_metrics::SbcMetrics;

use super::{AppState, Arc, GrpcConfig, GrpcServer, ShutdownSignal};
use crate::server::ServerStats;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Connects to `port` once the server listens on it.
async fn connect(port: u16) -> Result<Channel, Box<dyn std::error::Error>> {
    let endpoint = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))?;
    let up = async {
        loop {
            if let Ok(channel) = endpoint.connect().await {
                return channel;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    Ok(tokio::time::timeout(Duration::from_secs(5), up).await?)
}

/// `sbc-trunk-agent` can report trunk status to every build of the daemon.
#[tokio::test]
async fn trunk_status_can_be_published_in_every_build() -> TestResult {
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let config = GrpcConfig {
        enabled: true,
        listen_addr: format!("127.0.0.1:{port}").parse()?,
        ..GrpcConfig::default()
    };
    let state = Arc::new(AppState::new(
        SbcMetrics::standard(),
        Arc::new(ServerStats::default()),
    ));
    let shutdown = ShutdownSignal::new();
    #[cfg(not(feature = "cluster"))]
    let server = GrpcServer::new(config, state, shutdown.clone());
    #[cfg(feature = "cluster")]
    let server = GrpcServer::new(config, state, shutdown.clone(), None);
    let running = tokio::spawn(async move { server.run().await });

    let mut client = TrunkStatusPublishServiceClient::new(connect(port).await?);
    let answer = client
        .publish_trunk_status(PublishTrunkStatusRequest::default())
        .await?;
    assert!(answer.into_inner().accepted);

    shutdown.request_shutdown();
    tokio::time::timeout(Duration::from_secs(5), running).await???;
    Ok(())
}
