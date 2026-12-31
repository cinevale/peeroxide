//! The server side of a link reports the remote's address whichever way the
//! link was made, so that limits per address apply to it: dialled straight
//! back to the client, set up from the client's first packet, or
//! holepunched.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide::{JoinOpts, KeyPair, SwarmConfig, SwarmConnection, spawn as spawn_swarm};
use peeroxide_dht::hyperdht::{ConnectOpts, HyperDhtConfig, HyperDhtHandle, PeerConnection, spawn};
use peeroxide_dht::hyperdht_messages::{FIREWALL_CONSISTENT, FIREWALL_RANDOM};
use peeroxide_dht::messages::Ipv4Peer;
use peeroxide_dht::rpc::DhtConfig;

fn local_dht(bootstrap: Vec<String>, firewalled: bool) -> HyperDhtConfig {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.port = 0;
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = firewalled;
    if !firewalled {
        dht.ephemeral = Some(false);
    }
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    config
}

/// What the swarms log, to tell which way the server set a link up.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn count(&self, what: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .matches(what)
            .count()
    }
}

async fn wait_for(what: &str, mut probe: impl AsyncFnMut() -> bool) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !probe().await {
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// A swarm server announcing on a topic of a local testnet whose other
/// nodes are reachable, so that a firewalled server can classify its NAT.
struct Testnet {
    rt: UdxRuntime,
    nodes: Vec<HyperDhtHandle>,
    bootstrap: Vec<String>,
}

impl Testnet {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let rt = UdxRuntime::new()?;
        let (_, bs, _) = spawn(&rt, local_dht(vec![], false)).await?;
        let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
        let mut nodes = vec![bs];
        for _ in 0..3 {
            let (_, node, _) = spawn(&rt, local_dht(bootstrap.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
        }
        Ok(Self {
            rt,
            nodes,
            bootstrap,
        })
    }

    async fn server(
        &self,
        firewalled: bool,
    ) -> Result<
        (
            peeroxide::SwarmHandle,
            tokio::sync::mpsc::Receiver<SwarmConnection>,
        ),
        Box<dyn std::error::Error>,
    > {
        let mut config = SwarmConfig::default();
        config.dht = local_dht(self.bootstrap.clone(), firewalled);
        let (_, server, accepted) = spawn_swarm(config).await?;
        let mut server_only = JoinOpts::default();
        server_only.client = false;
        server.join([0x95; 32], server_only).await?;
        server.flush().await?;
        if firewalled {
            wait_for("the server to classify itself as firewalled", async || {
                matches!(
                    server.dht().firewalled().await,
                    Ok(FIREWALL_CONSISTENT | FIREWALL_RANDOM)
                )
            })
            .await?;
        }
        Ok((server, accepted))
    }

    async fn client(&self) -> Result<HyperDhtHandle, Box<dyn std::error::Error>> {
        let (_, client, _) = spawn(&self.rt, local_dht(self.bootstrap.clone(), true)).await?;
        client.bootstrapped().await?;
        Ok(client)
    }

    async fn destroy(self) -> Result<(), Box<dyn std::error::Error>> {
        for node in self.nodes {
            node.destroy().await?;
        }
        Ok(())
    }
}

/// The server's end of the link `client` made reports the address of the
/// client's end.
async fn reports_the_clients_address(
    path: &str,
    client: &PeerConnection,
    accepted: &mut tokio::sync::mpsc::Receiver<SwarmConnection>,
) -> Result<(), Box<dyn std::error::Error>> {
    let served = tokio::time::timeout(Duration::from_secs(10), accepted.recv())
        .await
        .map_err(|_| "the server delivered no connection")?
        .ok_or("connection channel closed")?;
    let port = client.socket.local_addr().await?.port();
    let expected: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    assert_eq!(
        served.peer.remote_addr,
        Some(expected),
        "{path} link, server side"
    );
    Ok(())
}

#[tokio::test]
async fn each_way_a_server_sets_a_link_up_reports_the_remote_address() {
    let log = Log::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
        .with_writer(move || writer.clone())
        .init();
    tokio::time::timeout(Duration::from_secs(120), run(log))
        .await
        .expect("timed out")
        .expect("failed");
}

async fn run(log: Log) -> Result<(), Box<dyn std::error::Error>> {
    let net = Testnet::start().await?;
    // Every link goes to the server's address on the testnet, not to the
    // host's other interfaces the server also advertises.
    let mut opts = ConnectOpts::default();
    opts.local_connection = false;

    // Dialled: the client's handshake reaches the server directly, and the
    // server connects its stream to the client's address.
    let (server, mut accepted) = net.server(false).await?;
    let server_pk = server.key_pair().public_key;
    let server_addr = Ipv4Peer {
        host: "127.0.0.1".to_string(),
        port: server.dht().local_port().await?,
    };
    let client = net.client().await?;
    let conn = client
        .connect_with_options(
            &KeyPair::generate(),
            server_pk,
            &[server_addr],
            &net.rt,
            opts.clone(),
        )
        .await?;
    assert_eq!(log.count("forwarded"), 0, "the handshake was relayed");
    reports_the_clients_address("dialled", &conn, &mut accepted).await?;

    // Set up from the client's first packet: its handshake comes through a
    // relay, to a server that is not firewalled.
    let conn = client
        .connect_with_options(&KeyPair::generate(), server_pk, &[], &net.rt, opts.clone())
        .await?;
    assert_eq!(log.count("forwarded"), 1, "the handshake was not relayed");
    reports_the_clients_address("first-packet", &conn, &mut accepted).await?;
    server.destroy().await?;

    // Holepunched: a firewalled server.
    let (server, mut accepted) = net.server(true).await?;
    let server_pk = server.key_pair().public_key;
    let conn = client
        .connect_with_options(&KeyPair::generate(), server_pk, &[], &net.rt, opts)
        .await?;
    assert_eq!(
        log.count("passive holepunch landed"),
        1,
        "the link was not holepunched"
    );
    reports_the_clients_address("holepunched", &conn, &mut accepted).await?;

    server.destroy().await?;
    client.destroy().await?;
    net.destroy().await
}
