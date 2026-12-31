//! `SwarmConfig::max_message_len` reaches the connections a swarm makes and
//! the ones it accepts: a message longer than it fails the read on the
//! receiving side, one within it is read.

use std::time::Duration;

use peeroxide::{JoinOpts, KeyPair, SwarmConfig, SwarmConnection, spawn as spawn_swarm};
use peeroxide_dht::hyperdht::{HyperDhtConfig, spawn};
use peeroxide_dht::rpc::DhtConfig;
use peeroxide_dht::secret_stream::SecretStreamError;

fn local_dht(bootstrap: Vec<String>) -> HyperDhtConfig {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.port = 0;
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = false;
    dht.ephemeral = Some(false);
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    config
}

/// 1007 bytes of plaintext are 1024 on the wire.
const MAX: usize = 1024;
const FITS: usize = MAX - 17;

#[tokio::test]
async fn a_message_over_max_message_len_fails_the_read_on_both_sides() {
    tokio::time::timeout(Duration::from_secs(60), run())
        .await
        .expect("timed out")
        .expect("failed");
}

async fn send_one_too_long(
    from: &mut SwarmConnection,
    to: &mut SwarmConnection,
) -> Result<(), Box<dyn std::error::Error>> {
    from.peer.stream.write(&[1u8; FITS]).await?;
    let got = tokio::time::timeout(Duration::from_secs(10), to.peer.stream.read()).await?;
    assert_eq!(
        got?,
        Some(vec![1u8; FITS]),
        "a message at the limit is read"
    );

    from.peer.stream.write(&[2u8; FITS + 1]).await?;
    let got = tokio::time::timeout(Duration::from_secs(10), to.peer.stream.read()).await?;
    assert!(
        matches!(got, Err(SecretStreamError::MessageTooLarge { len }) if len == MAX + 1),
        "a message over the limit must fail the read: {got:?}"
    );
    Ok(())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let rt = libudx::UdxRuntime::new()?;
    let (_, bs, _) = spawn(&rt, local_dht(vec![])).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
    let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone())).await?;
    node.bootstrapped().await?;

    let server_keys = KeyPair::generate();
    let mut config = SwarmConfig::default();
    config.dht = local_dht(bootstrap.clone());
    config.key_pair = Some(server_keys.clone());
    config.max_message_len = MAX;
    let (_, server, mut accepted) = spawn_swarm(config).await?;
    let mut server_only = JoinOpts::default();
    server_only.client = false;
    server.join([0x92; 32], server_only).await?;
    server.flush().await?;

    let mut config = SwarmConfig::default();
    config.dht = local_dht(bootstrap);
    config.max_message_len = MAX;
    let (_, client, mut conns) = spawn_swarm(config).await?;
    client.join_peer(server_keys.public_key).await?;

    let mut dialled = tokio::time::timeout(Duration::from_secs(30), conns.recv())
        .await?
        .ok_or("connection channel closed")?;
    let mut answered = tokio::time::timeout(Duration::from_secs(10), accepted.recv())
        .await?
        .ok_or("connection channel closed")?;

    send_one_too_long(&mut dialled, &mut answered).await?;
    send_one_too_long(&mut answered, &mut dialled).await?;

    client.destroy().await?;
    server.destroy().await?;
    node.destroy().await?;
    bs.destroy().await?;
    Ok(())
}
