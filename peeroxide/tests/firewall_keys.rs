//! `SwarmConfig::firewall_keys` refuses peers by key: a server does not
//! answer a refused key's handshake, a client does not dial a refused key,
//! and a key it allows connects as before.

use std::sync::Arc;
use std::time::Duration;

use peeroxide::{JoinOpts, KeyPair, SwarmConfig, spawn as spawn_swarm};
use peeroxide_dht::Router;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{HyperDhtConfig, spawn};
use peeroxide_dht::hyperdht_messages::{FIREWALL_UNKNOWN, NoisePayload, PEER_HANDSHAKE, UdxInfo};
use peeroxide_dht::noise::Keypair as NoiseKeypair;
use peeroxide_dht::noise_wrap::NoiseWrap;
use peeroxide_dht::rpc::{DhtConfig, UserRequestParams};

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

fn refusing(refused: [u8; 32]) -> SwarmConfig {
    let mut config = SwarmConfig::default();
    config.firewall_keys = Some(Arc::new(move |pk: &[u8; 32]| *pk == refused));
    config
}

fn server_only() -> JoinOpts {
    let mut opts = JoinOpts::default();
    opts.client = false;
    opts
}

async fn with_timeout(
    fut: impl std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
) {
    tokio::time::timeout(Duration::from_secs(90), fut)
        .await
        .expect("timed out")
        .expect("failed");
}

/// Send one PEER_HANDSHAKE as `client_kp` straight to the server, and return
/// whether it was answered with a reply.
async fn answered(
    client: &peeroxide_dht::hyperdht::HyperDhtHandle,
    client_kp: &KeyPair,
    server_pk: [u8; 32],
    server_addr: &peeroxide_dht::messages::Ipv4Peer,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut nw = NoiseWrap::new_initiator(
        NoiseKeypair {
            public_key: client_kp.public_key,
            secret_key: client_kp.secret_key,
        },
        server_pk,
    );
    let payload = NoisePayload {
        version: 1,
        error: 0,
        firewall: FIREWALL_UNKNOWN,
        holepunch: None,
        addresses4: vec![],
        addresses6: vec![],
        udx: Some(UdxInfo {
            version: 1,
            reusable_socket: false,
            id: 1,
            seq: 0,
        }),
        secret_stream: None,
        relay_through: None,
        relay_addresses: None,
    };
    let request =
        Router::encode_client_handshake(nw.send(&payload)?, None, Some(server_addr.clone()))?;
    let mut params = UserRequestParams::default();
    params.command = PEER_HANDSHAKE;
    params.target = Some(hash(&server_pk));
    params.value = Some(request);
    let resp = client
        .dht()
        .request(params, &server_addr.host, server_addr.port)
        .await;
    Ok(matches!(resp, Ok(r) if r.error == 0 && r.value.is_some()))
}

#[tokio::test]
async fn a_server_does_not_answer_a_refused_key() {
    with_timeout(server_side()).await;
}

async fn server_side() -> Result<(), Box<dyn std::error::Error>> {
    let rt = libudx::UdxRuntime::new()?;
    let (_, bs, _) = spawn(&rt, local_dht(vec![])).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
    let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone())).await?;
    node.bootstrapped().await?;

    let refused = KeyPair::generate();
    let mut config = refusing(refused.public_key);
    config.dht = local_dht(bootstrap.clone());
    let (_, server, mut accepted) = spawn_swarm(config).await?;
    server.join([0x93; 32], server_only()).await?;
    server.flush().await?;
    let server_pk = server.key_pair().public_key;
    let server_addr = peeroxide_dht::messages::Ipv4Peer {
        host: "127.0.0.1".to_string(),
        port: server.dht().local_port().await?,
    };

    let (_, client, _) = spawn(&rt, local_dht(bootstrap.clone())).await?;
    client.bootstrapped().await?;
    assert!(
        !answered(&client, &refused, server_pk, &server_addr).await?,
        "a refused key's handshake was answered"
    );
    assert!(
        answered(&client, &KeyPair::generate(), server_pk, &server_addr).await?,
        "an allowed key's handshake was not answered"
    );

    // An allowed swarm connects; the refused one does not.
    let mut config = SwarmConfig::default();
    config.dht = local_dht(bootstrap.clone());
    let (_, allowed, mut allowed_conns) = spawn_swarm(config).await?;
    allowed.join_peer(server_pk).await?;
    let conn = tokio::time::timeout(Duration::from_secs(30), allowed_conns.recv())
        .await
        .map_err(|_| "an allowed key did not connect")?
        .ok_or("connection channel closed")?;
    assert_eq!(conn.remote_public_key(), &server_pk);
    let _served = tokio::time::timeout(Duration::from_secs(10), accepted.recv())
        .await
        .map_err(|_| "the server delivered no connection")?;

    let mut config = SwarmConfig::default();
    config.dht = local_dht(bootstrap);
    config.key_pair = Some(refused);
    let (_, banned, mut banned_conns) = spawn_swarm(config).await?;
    banned.join_peer(server_pk).await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(8), banned_conns.recv())
            .await
            .is_err(),
        "a refused key connected"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .is_err(),
        "the server accepted a refused key"
    );

    banned.destroy().await?;
    allowed.destroy().await?;
    client.destroy().await?;
    server.destroy().await?;
    node.destroy().await?;
    bs.destroy().await?;
    Ok(())
}

#[tokio::test]
async fn a_client_does_not_dial_a_refused_key() {
    with_timeout(client_side()).await;
}

async fn client_side() -> Result<(), Box<dyn std::error::Error>> {
    let rt = libudx::UdxRuntime::new()?;
    let (_, bs, _) = spawn(&rt, local_dht(vec![])).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
    let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone())).await?;
    node.bootstrapped().await?;

    // Two servers on one topic: one the client allows, one it refuses.
    let topic = [0x94; 32];
    let mut servers = Vec::new();
    for _ in 0..2 {
        let mut config = SwarmConfig::default();
        config.dht = local_dht(bootstrap.clone());
        let (_, server, accepted) = spawn_swarm(config).await?;
        server.join(topic, server_only()).await?;
        server.flush().await?;
        servers.push((server, accepted));
    }
    let allowed_pk = servers[0].0.key_pair().public_key;
    let refused_pk = servers[1].0.key_pair().public_key;

    let mut config = refusing(refused_pk);
    config.dht = local_dht(bootstrap);
    let (_, client, mut conns) = spawn_swarm(config).await?;
    // Found on the topic, and joined by key: neither dials a refused key.
    let mut client_only = JoinOpts::default();
    client_only.server = false;
    client.join(topic, client_only).await?;
    client.join_peer(refused_pk).await?;
    client.flush().await?;

    let conn = tokio::time::timeout(Duration::from_secs(30), conns.recv())
        .await
        .map_err(|_| "the allowed server was not connected to")?
        .ok_or("connection channel closed")?;
    assert_eq!(conn.remote_public_key(), &allowed_pk);
    assert!(
        tokio::time::timeout(Duration::from_secs(8), conns.recv())
            .await
            .is_err(),
        "the client connected to a refused key"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), servers[1].1.recv())
            .await
            .is_err(),
        "the refused server was dialled"
    );

    client.destroy().await?;
    for (server, _) in servers {
        server.destroy().await?;
    }
    node.destroy().await?;
    bs.destroy().await?;
    Ok(())
}
