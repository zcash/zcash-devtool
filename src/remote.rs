use std::{borrow::Cow, fmt, future::Future, net::SocketAddr, path::Path, time::Duration};

use anyhow::anyhow;
use clap::Args;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};

use crate::{
    data::{Network, get_tor_dir},
    socks::SocksConnector,
};
use tracing::{info, warn};
use zcash_client_backend::{
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    tor,
};

#[cfg(test)]
pub(crate) mod testing;

/// The longest time to wait for a connection to a server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest time to wait for a server to start its response to a request.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// The time without data from the server, during a request, after which the client sends a ping.
/// A gRPC server can close a connection on which a client sends pings too often.
const PING_INTERVAL: Duration = Duration::from_secs(60);
/// The longest time to wait for the reply to a ping.
const PING_TIMEOUT: Duration = Duration::from_secs(20);

/// Limits how long a client of `endpoint` waits for a server that does not reply.
///
/// - Preconditions: None.
/// - Inputs: `endpoint` is the server to limit.
/// - Outputs: `endpoint` with the limits. A request fails if the server does not start its
///   response within [`RESPONSE_TIMEOUT`]. A response that takes longer to complete does not
///   fail while the server replies to pings.
/// - Side effects: None.
fn with_time_limits(endpoint: Endpoint) -> Endpoint {
    endpoint
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(RESPONSE_TIMEOUT)
        .http2_keep_alive_interval(PING_INTERVAL)
        .keep_alive_timeout(PING_TIMEOUT)
}

/// Identifies the network behind a lightwallet server.
///
/// - Preconditions: None.
/// - Inputs: `client` is a connected lightwallet client.
/// - Outputs: Server information with a distinct chain name for Regtest.
///   Returns an error if the server cannot supply the requested data.
/// - Side effects: Requests server information and, for Zinder on a chain
///   named `test` with Sapling active at height one, the first block after genesis.
pub(crate) async fn server_info(
    client: &mut CompactTxStreamerClient<Channel>,
) -> anyhow::Result<service::LightdInfo> {
    let mut info = client
        .get_lightd_info(service::Empty {})
        .await?
        .into_inner();
    // Zinder uses the BIP 70 name "test" for both Testnet and Regtest.
    // Testnet activated Sapling much later. Confirm the Regtest genesis
    // hash (Zebra's REGTEST_GENESIS_HASH) before changing the network name.
    if info.vendor == "Zinder" && info.chain_name == "test" && info.sapling_activation_height == 1 {
        let block = client
            .get_block(service::BlockId {
                height: 1,
                hash: vec![],
            })
            .await?
            .into_inner();
        let mut genesis = block.prev_hash;
        genesis.reverse();
        anyhow::ensure!(
            hex::encode(genesis)
                == "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327",
            "Unexpected genesis block for a Regtest server"
        );
        info.chain_name = "regtest".into();
    }
    Ok(info)
}

const YWALLET_MAINNET: &[Server<'_>] = &[
    Server::fixed("lwd1.zcash-infra.com", 9067),
    Server::fixed("lwd2.zcash-infra.com", 9067),
    Server::fixed("lwd3.zcash-infra.com", 9067),
    Server::fixed("lwd4.zcash-infra.com", 9067),
    Server::fixed("lwd5.zcash-infra.com", 9067),
    Server::fixed("lwd6.zcash-infra.com", 9067),
    Server::fixed("lwd7.zcash-infra.com", 9067),
    Server::fixed("lwd8.zcash-infra.com", 9067),
];

const ZEC_ROCKS_MAINNET: &[Server<'_>] = &[
    Server::fixed("zec.rocks", 443),
    Server::fixed("ap.zec.rocks", 443),
    Server::fixed("eu.zec.rocks", 443),
    Server::fixed("na.zec.rocks", 443),
    Server::fixed("sa.zec.rocks", 443),
];
const ZEC_ROCKS_TESTNET: &[Server<'_>] = &[Server::fixed("testnet.zec.rocks", 443)];

#[derive(Clone, Debug)]
pub(crate) enum ServerOperator {
    YWallet,
    ZecRocks,
}

impl ServerOperator {
    fn servers(&self, network: Network) -> &[Server<'_>] {
        match (self, network) {
            (ServerOperator::YWallet, Network::Main) => YWALLET_MAINNET,
            (ServerOperator::YWallet, Network::Test) => &[],
            (ServerOperator::ZecRocks, Network::Main) => ZEC_ROCKS_MAINNET,
            (ServerOperator::ZecRocks, Network::Test) => ZEC_ROCKS_TESTNET,
            // No operator hosts regtest; users must pass a custom host:port.
            #[cfg(feature = "regtest_support")]
            (_, Network::Regtest(_)) => &[],
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Servers {
    Hosted(ServerOperator),
    Custom(Vec<Server<'static>>),
}

impl Servers {
    pub(crate) fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "ywallet" => Ok(Self::Hosted(ServerOperator::YWallet)),
            "zecrocks" => Ok(Self::Hosted(ServerOperator::ZecRocks)),
            _ => s
                .split(',')
                .map(|sub| {
                    sub.rsplit_once(':').and_then(|(host, port_str)| {
                        port_str
                            .parse()
                            .ok()
                            .map(|port| Server::custom(host.into(), port))
                    })
                })
                .collect::<Option<_>>()
                .map(Self::Custom)
                .ok_or(anyhow!("'{}' must be one of ['ywallet', 'zecrocks'], or a comma-separated list of host:port", s)),
        }
    }

    pub(crate) fn pick(&self, network: Network) -> anyhow::Result<&Server<'_>> {
        // For now just use the first server in the list.
        match self {
            Servers::Hosted(server_operator) => server_operator
                .servers(network)
                .first()
                .ok_or(anyhow!("{:?} doesn't serve {:?}", server_operator, network)),
            Servers::Custom(servers) => Ok(servers.first().expect("not empty")),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Server<'a> {
    host: Cow<'a, str>,
    port: u16,
}

impl fmt::Display for Server<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Server<'static> {
    const fn fixed(host: &'static str, port: u16) -> Self {
        Self {
            host: Cow::Borrowed(host),
            port,
        }
    }
}

impl Server<'_> {
    fn custom(host: String, port: u16) -> Self {
        Self {
            host: Cow::Owned(host),
            port,
        }
    }

    fn use_tls(&self) -> bool {
        // localhost never has a cert, .onion uses Tor's encryption, remotes need TLS
        !matches!(self.host.as_ref(), "localhost" | "127.0.0.1" | "::1")
            && !self.host.ends_with(".onion")
    }

    /// The server's connection URI (scheme included), as reported by
    /// `wallet get-info`.
    pub(crate) fn uri(&self) -> String {
        self.endpoint()
    }

    fn endpoint(&self) -> String {
        format!(
            "{}://{}:{}",
            if self.use_tls() { "https" } else { "http" },
            self.host,
            self.port
        )
    }

    pub(crate) async fn connect_direct(&self) -> anyhow::Result<CompactTxStreamerClient<Channel>> {
        info!("Connecting to {}", self);

        let channel = with_time_limits(Channel::from_shared(self.endpoint())?);

        let channel = if self.use_tls() {
            let tls = ClientTlsConfig::new()
                .domain_name(self.host.to_string())
                .assume_http2(true)
                .with_webpki_roots();
            channel.tls_config(tls)?
        } else {
            channel
        };

        Ok(CompactTxStreamerClient::new(channel.connect().await?))
    }

    async fn connect_over_tor(
        &self,
        tor: &tor::Client,
    ) -> Result<CompactTxStreamerClient<Channel>, anyhow::Error> {
        if !self.use_tls() {
            return Err(anyhow!(
                "Cannot connect to local lightwalletd server over Tor"
            ));
        }

        info!("Connecting to {} over Tor", self);
        let endpoint = self.endpoint().try_into()?;
        // This tool's own use_tls()/endpoint() already special-case .onion hosts (see above), so
        // Tor connections here may legitimately target one; preserve that by allowing them.
        Ok(tor.connect_to_lightwalletd(endpoint, true).await?)
    }

    /// Connects to the server over Tor, unless it is running on localhost without HTTPS.
    pub(crate) async fn connect<F>(
        &self,
        tor: impl FnOnce() -> F,
    ) -> Result<CompactTxStreamerClient<Channel>, anyhow::Error>
    where
        F: Future<Output = anyhow::Result<tor::Client>>,
    {
        if self.use_tls() {
            self.connect_over_tor(&tor().await?).await
        } else {
            self.connect_direct().await
        }
    }

    /// Connects to the server via a SOCKS5 proxy.
    pub(crate) async fn connect_over_socks(
        &self,
        proxy_addr: SocketAddr,
    ) -> Result<CompactTxStreamerClient<Channel>, anyhow::Error> {
        info!("Connecting to {} via SOCKS proxy {}", self, proxy_addr);

        let connector = SocksConnector::new(proxy_addr);

        let uri: Uri = self.endpoint().parse()?;

        let mut endpoint = with_time_limits(Endpoint::from(uri.clone()));

        // Only add TLS for non-.onion addresses (use_tls already checks for this)
        if self.use_tls() {
            endpoint = endpoint.tls_config(
                ClientTlsConfig::new()
                    .domain_name(self.host.to_string())
                    .assume_http2(true)
                    .with_webpki_roots(),
            )?;
        }

        let channel = endpoint.connect_with_connector(connector).await?;

        Ok(CompactTxStreamerClient::with_origin(channel, uri))
    }
}

/// Determines how to connect to the lightwalletd server.
#[derive(Clone, Debug)]
pub(crate) enum ConnectionMode {
    /// Direct TCP connection (no proxy)
    Direct,
    /// Use the built-in Tor client
    BuiltInTor,
    /// Route through an external SOCKS5 proxy
    SocksProxy(SocketAddr),
}

/// Parse a connection mode from a string.
///
/// Supported formats:
/// - `direct` - Direct TCP connection (default)
/// - `tor` - Use the built-in Tor client (opt-in)
/// - `socks5://<host>:<port>` - Route through a SOCKS5 proxy
fn parse_connection_mode(s: &str) -> Result<ConnectionMode, String> {
    match s {
        "direct" => Ok(ConnectionMode::Direct),
        "tor" => Ok(ConnectionMode::BuiltInTor),
        s if s.starts_with("socks5://") => {
            let url_part = s.strip_prefix("socks5://").unwrap();
            let addr: SocketAddr = url_part
                .parse()
                .map_err(|_| format!("Invalid SOCKS5 proxy address: {}", url_part))?;
            Ok(ConnectionMode::SocksProxy(addr))
        }
        _ => Err(
            "Invalid connection mode. Use 'direct', 'tor', or 'socks5://<host>:<port>'".to_string(),
        ),
    }
}

/// CLI arguments for server connection configuration.
#[derive(Debug, Args, Clone)]
pub(crate) struct ConnectionArgs {
    /// The server to connect to (default is "zecrocks")
    #[arg(short, long, default_value = "zecrocks", value_parser = Servers::parse)]
    pub(crate) server: Servers,

    /// Connection mode: "direct" (default), "tor", or "socks5://<host>:<port>".
    /// Tor is opt-in: pass "--connection tor" to route over the built-in Tor
    /// client.
    #[arg(long, default_value = "direct", value_parser = parse_connection_mode)]
    pub(crate) connection: ConnectionMode,

    /// Deprecated: use --connection direct instead
    #[arg(long, hide = true)]
    pub(crate) disable_tor: bool,
}

impl ConnectionArgs {
    /// Returns the configured connection mode.
    pub(crate) fn mode(&self) -> ConnectionMode {
        if self.disable_tor {
            warn!("--disable-tor is deprecated, use --connection direct instead");
            return ConnectionMode::Direct;
        }
        self.connection.clone()
    }

    /// Connects to the configured server using the appropriate connection mode.
    pub(crate) async fn connect<P: AsRef<Path>>(
        &self,
        network: Network,
        wallet_dir: Option<P>,
    ) -> Result<CompactTxStreamerClient<Channel>, anyhow::Error> {
        let server = self.server.pick(network)?;

        match self.mode() {
            ConnectionMode::Direct => server.connect_direct().await,
            ConnectionMode::BuiltInTor => server.connect(|| tor_client(wallet_dir.as_ref())).await,
            ConnectionMode::SocksProxy(proxy_addr) => server.connect_over_socks(proxy_addr).await,
        }
    }
}

pub(crate) async fn tor_client<P: AsRef<Path>>(
    wallet_dir: Option<P>,
) -> anyhow::Result<tor::Client> {
    let tor_dir = get_tor_dir(wallet_dir);

    // Ensure Tor directory exists.
    tokio::fs::create_dir_all(&tor_dir).await?;

    Ok(tor::Client::create(&tor_dir, |_| {}).await?)
}

#[cfg(test)]
mod tests {
    use super::{
        testing::{Response, StalledServer},
        *,
    };

    /// Longer than each limit of a connection. The tests pause the clock, so no test waits this
    /// long.
    const LONG_WAIT: Duration = Duration::from_secs(3600);

    async fn connect(server: &StalledServer) -> CompactTxStreamerClient<Channel> {
        let servers = Servers::parse(&server.address).unwrap();
        let server = servers.pick(Network::Main).unwrap();
        server.connect_direct().await.unwrap()
    }

    #[tokio::test]
    async fn when_the_server_sends_no_response_a_direct_request_fails() {
        let server = StalledServer::start(Response::Nothing).await;
        let mut client = connect(&server).await;

        tokio::time::pause();
        let response = tokio::time::timeout(
            LONG_WAIT,
            client.get_tree_state(service::BlockId::default()),
        )
        .await
        .expect("the client gives up");
        assert!(response.is_err());
    }

    #[tokio::test]
    async fn when_the_connection_dies_during_a_stream_the_stream_fails() {
        let server = StalledServer::start(Response::HeadersOnly).await;
        let mut client = connect(&server).await;
        let mut blocks = client
            .get_block_range(service::BlockRange::default())
            .await
            .unwrap()
            .into_inner();

        tokio::time::pause();
        let block = tokio::time::timeout(LONG_WAIT, blocks.message())
            .await
            .expect("the client gives up");
        assert!(block.is_err());
    }
}
