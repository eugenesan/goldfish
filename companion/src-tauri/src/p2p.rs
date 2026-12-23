//! The wallet's chain data from Bitcoin's peer-to-peer network with compact
//! block filters (BIP157/158): no server learns which addresses are the
//! wallet's. Peers send a small filter per block; Dove checks them itself
//! and fetches only whole blocks that match.
//!
//! A sync has two parts. The block headers come from a headers-only kyoto
//! node ([`bip157`], as released), which checks their proof of work: from
//! your own node when there is one (`p2p://host:port`), else from peers the
//! DNS seeds give. Then the scan ([`crate::node::Node::sync`], the same one
//! a `bitcoind://` node's sync runs) takes filters and blocks from your
//! node where it has them, and from other peers for the rest: filters from
//! several at once, each checked against the hashes three of them gave;
//! blocks each from its own peer, checked against the headers.
//!
//! Each call runs for as long as it needs, then stops: nothing runs in the
//! background and nothing is written to disk.
//!
//! Broadcasts ([`broadcast`]) go straight to the network over the built-in
//! Tor ([`crate::tor`]), whatever the wallet syncs from: not to a server,
//! which knows the wallet's addresses and would tie the transaction to them,
//! and not from this computer's IP.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::p2p::ServiceFlags;
use bdk_wallet::bitcoin::{BlockHash, Network, Transaction, Txid};
use bdk_wallet::Wallet;
use bip157::chain::{BlockHeaderChanges, ChainState};
use bip157::{tokio, Builder as NodeBuilder, Event, HashCheckpoint, Requester, Socks5Proxy, TrustedPeer};

use crate::node::{Node, NodeScan, SyncTarget};
use crate::{err, FeeRates, Res};

/// A wallet's first sync scans filters from here: native segwit, so nothing
/// older on mainnet is ours.
fn anchor(network: Network) -> HashCheckpoint {
    match network {
        Network::Bitcoin => HashCheckpoint::segwit_activation(),
        n => HashCheckpoint::from_genesis(n),
    }
}

/// Mainnet blocks every 10,000 from 490,000: height, hash, and the time in
/// its header (unix seconds). A wallet's birthday ([`birthday_checkpoint`])
/// starts its first scan at the last of these before it, not at segwit's
/// activation. Taken from an Electrum server and checked against two
/// others; each hash's proof of work shows in its leading zeros, and the
/// node checks every header after it against it, so a wrong one here would
/// stop the sync, not change what it finds.
const MAINNET_CHECKPOINTS: &[(u32, &str, u64)] = &[
    (490000, "000000000000000000de069137b17b8d5a3dfbd5b145b2dcfb203f15d0c4de90", 1508090237),
    (500000, "00000000000000000024fb37364cbf81fd49cc2d51c09c75c35433c3a1945d04", 1513622125),
    (510000, "000000000000000000152678f83ec36b6951ed3f7e1cc3b04c5828cab8017329", 1519083654),
    (520000, "0000000000000000000d26984c0229c9f6962dc74db0a6d525f2f1640396f69c", 1524739217),
    (530000, "000000000000000000024e9be1c7b56cab6428f07920f21ad8457221a91371ae", 1530421638),
    (540000, "00000000000000000011b3e92e82e0f9939093dccc3614647686c20e5ebe3aa6", 1536120856),
    (550000, "000000000000000000223b7a2298fb1c6c75fb0efc28a4c56853ff4112ec6bc9", 1542162941),
    (560000, "0000000000000000002c7b276daf6efb2b6aa68e2ce3be67ef925b3264ae7122", 1548389645),
    (570000, "0000000000000000000822cf76247f1ecec0a82dbecb3b482ec4d2d154e0cd1d", 1554283208),
    (580000, "00000000000000000003a93e72663961c2449dd1c92a004d39a6ff0df4ac72a3", 1560113607),
    (590000, "000000000000000000061610767eaa0394cab83c70ff1c09dd6b2a2bdad5d1d1", 1565743888),
    (600000, "00000000000000000007316856900e76b4f7a9139cfbfba89842c8d196cd5f91", 1571443461),
    (610000, "0000000000000000000a6f607f74db48dae0a94022c10354536394c17672b7f7", 1577447627),
    (620000, "0000000000000000000a9fae27289c097e69ca79f54183cae5b52a5e5a3c4cfa", 1583246560),
    (630000, "000000000000000000024bead8df69990852c202db0e0097c1a12ea637d7e96d", 1589225023),
    (640000, "0000000000000000000b3021a283b981dd08f4ccf318b684b214f995d102af43", 1595230869),
    (650000, "0000000000000000000060e32d547b6ae2ded52aadbc6310808e4ae42b08cc6a", 1601077165),
    (660000, "00000000000000000008eddcaf078f12c69a439dde30dbb5aac3d9d94e9c18f6", 1607132955),
    (670000, "0000000000000000000411ab5253403532ca82aa6cfe164b4261829155a919f4", 1612962571),
    (680000, "000000000000000000076c036ff5119e5a5a74df77abf64203473364509f7732", 1618999138),
    (690000, "00000000000000000002a23d6df20eecec15b21d32c75833cce28f113de888b7", 1625643787),
    (700000, "0000000000000000000590fc0f3eba193a278534220b2b37e9849e1a770ca959", 1631333672),
    (710000, "00000000000000000007822e1ddba0bed6a55f0072aa1584c70a2f81c275f587", 1637076118),
    (720000, "00000000000000000000664d48a530c8a9047ae31f6ba81ff5c49c22072d4536", 1642919046),
    (730000, "0000000000000000000384f28cb3b9cf4377a39cfd6c29ae9466951de38c0529", 1648829449),
    (740000, "00000000000000000005f28764680afdbd8375216ff8f30b17eeb26bd98aac63", 1654751887),
    (750000, "0000000000000000000592a974b1b9f087cb77628bb4a097d5c2c11b3476a58e", 1660845772),
    (760000, "00000000000000000003e1d91b245eb32787afb10afe49b61621375361221c38", 1666548007),
    (770000, "00000000000000000004ea65f5ffe55bfc0adbc001d3a8e154cc9f19da959ba8", 1672651665),
    (780000, "00000000000000000000b0e5e00e6cd256aa03b58f01454ebe2f2c63c750a421", 1678361724),
    (790000, "00000000000000000001ba9dc00c25c451516958a640a0c4c556a291bbf9d63e", 1684240076),
    (800000, "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054", 1690168629),
    (810000, "000000000000000000028028ca82b6aa81ce789e4eb9e0321b74c3cbaf405dd1", 1696067464),
    (820000, "00000000000000000000ba232574c32b4f0cd023e133c05125310625626d6571", 1701860856),
    (830000, "000000000000000000011d55599ed27d7efca05f5849b755319c89eb2cffbc1f", 1707675457),
    (840000, "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5", 1713571767),
    (850000, "00000000000000000002a0b5db2a7f8d9087464c2586b546be7bce8eb53b8187", 1719689674),
    (860000, "0000000000000000000095dd5c0c8e176a6498eb335c491b96df1a1ae178bfbd", 1725539528),
    (870000, "0000000000000000000152dd9d6059126e4e4dbc2732246bef2b8496ef1d971d", 1731419746),
    (880000, "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880", 1737337343),
    (890000, "00000000000000000001f49fb5fb37753c06d78f1a811d707aebf6194bb147e5", 1743269341),
    (900000, "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a", 1749188499),
    (910000, "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821", 1755163555),
    (920000, "000000000000000000005e9de5d9e008d923ced659896d9ad012e347882bdc87", 1760995477),
    (930000, "00000000000000000000df0f80044130bb616de91fb0a1d61f27cdcf20458233", 1767006884),
    (940000, "000000000000000000002afe1e2f7e176047529419532b2a6773c45623a02c12", 1773063620),
    (950000, "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff", 1779141269),
    (960000, "000000000000000000001268aab06132c2dd203f77b6020462cd177942d6959d", 1785256412),
    (970000, "000000000000000000014e6a9bad5f954f266cfb3e8f63f8c2fb7967f29b5a07", 1791197130),
];

/// A day of room: a block's time can run up to two hours ahead of the
/// clock, and a birthday is a date, not a moment.
const BIRTHDAY_MARGIN_S: u64 = 24 * 60 * 60;

/// Where the first scan of a wallet created at `birthday` (unix seconds)
/// starts: the last checkpoint at least a day before it. None on test
/// networks (they scan from their first block, which is quick) and for a
/// birthday before the first checkpoint (segwit's activation then).
pub fn birthday_checkpoint(network: Network, birthday: u64) -> Option<HashCheckpoint> {
    if network != Network::Bitcoin {
        return None;
    }
    let (height, hash, _) = MAINNET_CHECKPOINTS.iter().rev().find(|(_, _, time)| time + BIRTHDAY_MARGIN_S <= birthday)?;
    HashCheckpoint::try_from((*height, hash.to_string())).ok()
}

/// Where a new wallet's headers start ("this wallet is new": no past blocks
/// to scan, only the tip to find): the last checkpoint on mainnet.
fn latest(network: Network) -> HashCheckpoint {
    match MAINNET_CHECKPOINTS.last() {
        Some((height, hash, _)) if network == Network::Bitcoin => HashCheckpoint::try_from((*height, hash.to_string())).unwrap_or_else(|_| anchor(network)),
        _ => anchor(network),
    }
}

/// Block hashes kept from the last header syncs in Private, per network
/// (`headers-<chain>.bin` in Dove's data folder): "GFH1", the height of the
/// first (u32, little-endian), then each hash. Headers are the same for
/// everyone, so they tell nothing about the wallet; a rescan (a creation
/// date moved earlier) then fetches only the newest.
const HEADERS_FILE: &str = "headers";
/// The kept hashes' last few are fetched again with the newer ones, in case
/// a reorg replaced them since.
const REFETCH: u32 = 6;

use bdk_wallet::bitcoin::hashes::Hash as _;

fn headers_path(network: Network) -> Option<std::path::PathBuf> {
    Some(crate::node::data_dir()?.join(format!("{HEADERS_FILE}-{network}.bin")))
}

/// The kept block hashes: the first one's height, and all of them.
fn read_headers(network: Network) -> Option<(u32, Vec<BlockHash>)> {
    read_headers_at(&headers_path(network)?)
}

fn read_headers_at(path: &std::path::Path) -> Option<(u32, Vec<BlockHash>)> {
    let bytes = std::fs::read(path).ok()?;
    let rest = bytes.strip_prefix(b"GFH1")?;
    let (h0, rest) = rest.split_at_checked(4)?;
    let h0 = u32::from_le_bytes(h0.try_into().ok()?);
    if rest.is_empty() || rest.len() % 32 != 0 {
        return None;
    }
    let hashes = rest.chunks(32).map(|c| BlockHash::from_byte_array(c.try_into().unwrap())).collect();
    Some((h0, hashes))
}

/// Keep `hashes` (from height `from` on), joined to the `kept` ones below
/// them when they meet; only the new end is written when the rest is the same.
fn write_headers(network: Network, kept: Option<(u32, Vec<BlockHash>)>, from: u32, hashes: &[BlockHash]) {
    if let Some(path) = headers_path(network) {
        write_headers_at(&path, kept, from, hashes);
    }
}

fn write_headers_at(path: &std::path::Path, kept: Option<(u32, Vec<BlockHash>)>, from: u32, hashes: &[BlockHash]) {
    use std::io::Write;
    // the kept ones below `from`, when they reach it and agree there
    let below = kept.as_ref().and_then(|(h0, hs)| {
        let at = from.checked_sub(*h0)? as usize;
        (at <= hs.len() && hs.get(at).is_none_or(|h| Some(h) == hashes.first())).then(|| (*h0, &hs[..at]))
    });
    let (h0, all): (u32, Vec<BlockHash>) = match below {
        Some((h0, b)) => (h0, b.iter().chain(hashes).copied().collect()),
        None => (from, hashes.to_vec()),
    };
    // the same start and all the kept ones still there: add the new end
    if let Some((k0, hs)) = &kept {
        if *k0 == h0 && all.len() >= hs.len() && all[..hs.len()] == hs[..] {
            let tail: Vec<u8> = all[hs.len()..].iter().flat_map(|h| h.to_byte_array()).collect();
            let added = std::fs::OpenOptions::new().append(true).open(path).and_then(|mut f| f.write_all(&tail));
            if added.is_ok() {
                return;
            }
        }
    }
    let mut bytes = Vec::with_capacity(8 + all.len() * 32);
    bytes.extend(b"GFH1");
    bytes.extend(h0.to_le_bytes());
    bytes.extend(all.iter().flat_map(|h| h.to_byte_array()));
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, path)).is_err() {
        eprintln!("companion: couldn't keep the block headers");
    }
}

/// Forget the kept block hashes of `network`: the next sync fetches them all.
pub fn forget_headers(network: Network) {
    if let Some(path) = headers_path(network) {
        let _ = std::fs::remove_file(path);
    }
}

/// What a sync stopped on purpose returns.
pub const STOPPED: &str = "stopped";
/// The headers from `start`, a block of the kept ones; when that fails (a
/// reorg deeper than [`REFETCH`] replaced it, and the header node won't
/// take headers that don't connect to it), from `from`, the wallet's own,
/// without the kept ones in `hashes`: else the same failure every sync. A
/// stopped sync isn't tried again.
fn from_kept_or_not(
    start: HashCheckpoint,
    from: HashCheckpoint,
    hashes: &mut Vec<BlockHash>,
    mut fetch: impl FnMut(HashCheckpoint) -> Res<Vec<BlockHash>>,
) -> Res<Vec<BlockHash>> {
    match fetch(start) {
        Err(e) if start != from && e != STOPPED => {
            eprintln!("companion: headers from the kept ones at {} failed ({e}): from {} instead", start.height, from.height);
            hashes.clear();
            fetch(from)
        }
        r => r,
    }
}

/// The header node gave up: no peer to sync from.
const NO_PEERS: &str = "the node stopped: no peers";

/// Stop waiting on the network after this long.
const SYNC_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CALL_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// The header sync's share of a sync's progress, in percent: the scan after
/// it takes far longer.
pub const HEADER_SHARE: u32 = 10;
/// Steps of the header sync: finding a peer, then the headers.
const HEADER_STEPS: u8 = 2;

/// How long a peer gets to answer through a proxy. The node's default is 2
/// seconds, but through Tor each connection first builds a circuit of its
/// own (see [`crate::tor`]), which alone often takes longer: almost every
/// peer timed out, and a sync could wait minutes for its first one.
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a peer gets to answer a request (headers, a block) before it's
/// dropped. A block can be 2 MB: over Tor, more than kyoto's 5 seconds.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a broadcast waits for a peer to ask for the transaction.
const SEND_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct P2p {
    network: Network,
    /// your own node; else peers from DNS seeds
    peer: Option<TrustedPeer>,
    /// that node's `host:port` (a local name already looked up), to ask
    /// what it offers ([`P2p::own_services`]) and to fetch from
    own: Option<String>,
    /// it's at a local address: dialed directly, never through the proxy
    local: bool,
    proxy: Option<Socks5Proxy>,
    /// the proxy setting, resolved (`socks5://host:port`, or empty)
    proxy_setting: String,
    /// where the header chain starts for broadcasts and fee rates, from
    /// [`start_for`]: near the wallet's last synced block, so only a few
    /// headers are fetched
    pub start: Option<HashCheckpoint>,
    /// when the wallet was created (unix seconds), if the user said: its
    /// first scan starts there ([`birthday_checkpoint`])
    pub birthday: Option<u64>,
    /// how peers are reached
    route: Route,
    /// other peers, reached directly at these, not found through the DNS
    /// seeds (tests on regtest, which has none)
    direct: Option<Vec<String>>,
    /// decoys per block fetched from other peers, and random waits between
    /// fetches ([`crate::ServerConfig`])
    pub decoys: usize,
    pub pace: bool,
}

/// How peers are reached: through the built-in Tor, through a proxy of the
/// user's, or directly.
#[derive(serde::Serialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    #[default]
    Direct,
    Tor,
    Proxy,
}

impl Route {
    /// For a proxy setting as resolved (`socks5://host:port`, or empty).
    pub fn of(proxy: &str) -> Route {
        let addr = proxy.trim().trim_start_matches("socks5h://").trim_start_matches("socks5://");
        match addr.parse::<SocketAddr>() {
            _ if addr.is_empty() => Route::Direct,
            // the built-in Tor, not started yet ([`crate::node::Peers::Tor`])
            _ if addr == "tor" => Route::Tor,
            Ok(a) if crate::tor::is_builtin(a) => Route::Tor,
            _ => Route::Proxy,
        }
    }
}

/// The DNS seeds the node asks when it has no peers (bip157's list).
fn dns_seeds(network: Network) -> &'static [&'static str] {
    match network {
        Network::Bitcoin => &[
            "dnsseed.bluematt.me",
            "seed.bitcoin.jonasschnelli.ch",
            "seed.btc.petertodd.net",
            "seed.bitcoin.sprovoost.nl",
            "dnsseed.emzy.de",
            "seed.bitcoin.wiz.biz",
            "seed.mainnet.achownodes.xyz",
            "seed.rustaceanrob.com",
        ],
        Network::Signet => &["seed.dlsouza.lol", "seed.signet.bitcoin.sprovoost.nl", "seed.signet.achownodes.xyz"],
        Network::Testnet4 => &["seed.testnet4.bitcoin.sprovoost.nl", "seed.testnet4.wiz.biz"],
        Network::Testnet => &[
            "testnet-seed.bitcoin.jonasschnelli.ch",
            "seed.tbtc.petertodd.net",
            "testnet-seed.bluematt.me",
            "seed.testnet.achownodes.xyz",
        ],
        _ => &[],
    }
}

/// Each seed name is looked up this many times through a proxy, over
/// different circuits: a lookup through Tor gives one address, a random one
/// of the seed's.
const SEED_LOOKUPS: usize = 3;
/// What has come back by then is used; the rest is left.
const SEED_WAIT: Duration = Duration::from_secs(6);
/// Looked-up peers are kept in memory (never on disk) this long.
const SEEDS_KEPT: Duration = Duration::from_secs(30 * 60);
/// Looked-up peers: for which network, through which proxy ("" directly),
/// when, and the peers.
type KeptSeeds = (Network, String, Instant, Vec<IpAddr>);
static SEEDS: Mutex<Option<KeptSeeds>> = Mutex::new(None);

/// Peers serving compact block filters, from the DNS seeds, in a random
/// order: `x49.` asks a seed for peers with filters; on test networks the
/// plain name too. Every lookup goes out at once (about 25 peers in 3 to 6
/// seconds), the way `proxy` says: over the built-in Tor (none when it
/// isn't running), through a SOCKS5 proxy of yours with Tor's RESOLVE (as
/// Tor's own SOCKS port has; none from a proxy without it), or with this
/// computer's resolver when there's no proxy.
pub fn seed_peers(network: Network, proxy: &str) -> Vec<IpAddr> {
    let route = Route::of(proxy);
    let socks = proxy.trim().trim_start_matches("socks5h://").trim_start_matches("socks5://").to_string();
    let mut kept = SEEDS.lock().unwrap();
    if let Some((n, p, at, ips)) = kept.as_ref() {
        if *n == network && *p == socks && at.elapsed() < SEEDS_KEPT {
            return ips.iter().copied().collect::<HashSet<_>>().into_iter().collect();
        }
    }
    // the built-in Tor, started for this: no lookup at all if it won't
    if proxy.trim() == "tor" && crate::tor::proxy().is_err() {
        return vec![];
    }
    let prefixes: &[&str] = if network == Network::Bitcoin { &["x49."] } else { &["x49.", ""] };
    // a lookup here gives all of a seed's addresses at once
    let rounds = if route == Route::Direct { 1 } else { SEED_LOOKUPS };
    let names: Vec<String> = (0..rounds)
        .flat_map(|_| dns_seeds(network).iter().flat_map(|s| prefixes.iter().map(move |p| format!("{p}{s}"))))
        .collect();
    if names.is_empty() {
        return vec![];
    }
    // a set: each address once, in an order of its own
    let began = Instant::now();
    let found = match route {
        Route::Tor => crate::tor::resolve_all(&names, SEED_WAIT),
        Route::Proxy => socks_resolve_all(&socks, &names, SEED_WAIT),
        Route::Direct => resolve_all(&names, SEED_WAIT),
    };
    let ips: Vec<IpAddr> = found.into_iter().collect::<HashSet<_>>().into_iter().collect();
    let how = match route {
        Route::Tor => " over Tor",
        Route::Proxy => " through your proxy",
        Route::Direct => "",
    };
    eprintln!("p2p: {} peers from the DNS seeds{how} in {:.1?}", ips.len(), began.elapsed());
    if !ips.is_empty() {
        *kept = Some((network, socks, Instant::now(), ips.clone()));
    }
    ips
}

/// [`seed_peers`] as `host:port`, at the chain's usual port.
pub fn seed_addrs(network: Network, proxy: &str) -> Vec<String> {
    let port = crate::node::peer_port(network);
    seed_peers(network, proxy).into_iter().map(|ip| SocketAddr::new(ip, port).to_string()).collect()
}

/// `names` looked up with this computer's resolver, all at once; what came
/// back within `wait`.
fn resolve_all(names: &[String], wait: Duration) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    gather(names, wait, |name| (name.as_str(), 8333).to_socket_addrs().map(|a| a.map(|a| a.ip()).collect()).unwrap_or_default())
}

/// `names` looked up through the SOCKS5 proxy at `socks` with Tor's RESOLVE
/// command, all at once; what came back within `wait`.
fn socks_resolve_all(socks: &str, names: &[String], wait: Duration) -> Vec<IpAddr> {
    let socks = socks.to_string();
    gather(names, wait, move |name| socks_resolve(&socks, name).into_iter().collect())
}

fn socks_resolve(socks: &str, name: &str) -> Option<IpAddr> {
    use std::io::{Read, Write};
    let addr: SocketAddr = socks.parse().ok()?;
    let mut s = std::net::TcpStream::connect_timeout(&addr, SEED_WAIT).ok()?;
    s.set_read_timeout(Some(SEED_WAIT)).ok()?;
    s.write_all(&[5, 1, 0]).ok()?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).ok()?;
    if r != [5, 0] || name.len() > 255 {
        return None;
    }
    let mut req = vec![5, 0xF0, 0, 3, name.len() as u8];
    req.extend(name.as_bytes());
    req.extend([0, 0]);
    s.write_all(&req).ok()?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).ok()?;
    if head[1] != 0 {
        return None;
    }
    match head[3] {
        1 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).ok()?;
            Some(IpAddr::from(ip))
        }
        4 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).ok()?;
            Some(IpAddr::from(ip))
        }
        _ => None,
    }
}

/// `look` on each of `names` at once, each on a thread of its own; what
/// came back within `wait`.
fn gather(names: &[String], wait: Duration, look: impl Fn(&String) -> Vec<IpAddr> + Send + Sync + Clone + 'static) -> Vec<IpAddr> {
    let (tx, rx) = std::sync::mpsc::channel();
    for name in names {
        let (tx, name, look) = (tx.clone(), name.clone(), look.clone());
        std::thread::spawn(move || drop(tx.send(look(&name))));
    }
    drop(tx);
    let deadline = Instant::now() + wait;
    let mut ips = vec![];
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(found) => ips.extend(found),
            Err(_) => break,
        }
    }
    ips
}

/// A block a few below the wallet's tip, so a node started there has the
/// last blocks' headers for fee rates (a node knows no header at its start).
pub fn start_for(wallet: &Wallet) -> Option<HashCheckpoint> {
    let tip = wallet.latest_checkpoint();
    let cp = tip.iter().find(|cp| cp.height() + 4 <= tip.height())?;
    (cp.height() > 0).then(|| HashCheckpoint::new(cp.height(), cp.hash()))
}

/// What the header sync tells the thread that waits on it.
enum Heard {
    Peer,
    Height(u32),
    Done(Res<(u32, Vec<BlockHash>)>),
}

impl P2p {
    /// `rest` is what follows `p2p://`: empty for peers found on the
    /// network, `host:port` for your own node. `proxy` is a SOCKS5 address
    /// (`socks5://127.0.0.1:9050` for Tor).
    pub fn new(network: Network, rest: &str, proxy: &str) -> Res<P2p> {
        let rest = rest.trim().trim_end_matches('/');
        let mut own = None;
        let mut local = false;
        let peer = if rest.is_empty() {
            None
        } else {
            let (host, port) = rest.rsplit_once(':').ok_or("your node needs a port, like p2p://192.168.1.10:8333")?;
            let port: u16 = port.parse().map_err(|_| "p2p: that port isn't a number")?;
            let host = host.trim_start_matches('[').trim_end_matches(']');
            local = crate::local_host(host);
            Some(match host.parse::<std::net::IpAddr>() {
                Ok(ip) => TrustedPeer::from_socket_addr(SocketAddr::new(ip, port)),
                // a local name (`.local`, `localhost`) is looked up here, as
                // a proxy can't: at its address the node is dialed directly
                Err(_) if local => {
                    use std::net::ToSocketAddrs;
                    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map(|a| a.collect()).unwrap_or_default();
                    let addr = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).ok_or_else(|| format!("Can't find {host} on your network. Is your node on?"))?;
                    own = Some(addr.to_string());
                    TrustedPeer::from_socket_addr(*addr)
                }
                Err(_) => TrustedPeer::from_hostname(host, port),
            })
        };
        if own.is_none() && !rest.is_empty() {
            own = Some(rest.to_string());
        }
        let route = Route::of(proxy);
        let socks = match proxy.trim() {
            "" => None,
            p => {
                let addr = p.trim_start_matches("socks5h://").trim_start_matches("socks5://");
                let addr: SocketAddr = addr.parse().map_err(|_| "p2p takes a SOCKS5 proxy by IP, like socks5://127.0.0.1:9050 (Tor)")?;
                Some(addr)
            }
        };
        let proxy_setting = socks.map(|a| format!("socks5://{a}")).unwrap_or_default();
        Ok(P2p { network, peer, own, local, proxy: socks.map(Socks5Proxy::new), proxy_setting, start: None, birthday: None, route, direct: None, decoys: crate::node::DECOYS, pace: false })
    }

    /// Other peers at these addresses, reached directly, one of them
    /// enough for filters: for tests on regtest, which has no DNS seeds.
    pub fn other_peers(mut self, peers: Vec<String>) -> P2p {
        self.direct = Some(peers);
        self
    }

    /// A headers-only node from `from`: on your own node alone when there
    /// is one (dialed directly at a local address), else on peers the DNS
    /// seeds give, looked up ahead (kept a while). Peers needn't serve
    /// filters for headers, nor keep every block: a pruned node has them
    /// all. `own` is what your node offers ([`P2p::own_services`]): the
    /// caller asks, and stops when the node can't be reached.
    fn header_node(&self, from: HashCheckpoint, own: Option<ServiceFlags>) -> NodeBuilder {
        let through_proxy = self.proxy.is_some() && !self.local;
        let timeout = if through_proxy { PROXY_RESPONSE_TIMEOUT } else { RESPONSE_TIMEOUT };
        let mut b = NodeBuilder::new(self.network).response_timeout(timeout).chain_state(ChainState::Checkpoint(from)).headers_only_sync();
        if let Some(mut peer) = self.peer.clone() {
            b = b.whitelist_only().required_peers(1);
            // BIP324's v2 transport when it offers it. Kyoto gives up on a
            // peer whose v2 handshake fails, so the same node is there twice,
            // as a v1 peer too: it takes the last one added first, the other
            // only if that fails. Through a proxy kyoto speaks v1 anyway.
            if !through_proxy && own.is_some_and(|s| s.has(ServiceFlags::P2P_V2)) {
                b = b.add_peer(peer.clone());
                peer.set_services(ServiceFlags::P2P_V2);
            }
            b = b.add_peer(peer);
        } else {
            b = b.add_peers(seed_peers(self.network, &self.proxy_setting).into_iter().map(TrustedPeer::from_ip));
        }
        if let (Some(proxy), true) = (self.proxy.clone(), through_proxy) {
            b = b.socks5_proxy(proxy).handshake_timeout(PROXY_CONNECT_TIMEOUT);
        }
        b
    }

    /// What your own node offers, from a version handshake (a few seconds;
    /// over the proxy unless it's at a local address). None without one.
    fn own_services(&self) -> Option<Res<ServiceFlags>> {
        let own = self.own.as_deref()?;
        let socks = self.proxy_setting.strip_prefix("socks5://");
        Some(crate::node::peer_services(own, socks, self.network).map_err(|e| format!("Can't reach your node at {own}: {e}")))
    }

    /// For Settings: what your own node offers and where a sync gets what.
    /// None without an own node; an error when it can't be reached.
    pub fn describe(&self) -> Res<Option<String>> {
        let Some(services) = self.own_services() else { return Ok(None) };
        let services = services?;
        let peers = match self.route {
            Route::Tor => "other peers over Tor",
            Route::Proxy => "other peers through your proxy",
            Route::Direct => "other peers directly (they see your IP address)",
        };
        let tip = "blockfilterindex=1 and peerblockfilters=1 in its bitcoin.conf let it share its own.";
        Ok(Some(match (services.has(ServiceFlags::COMPACT_FILTERS), services.has(ServiceFlags::NETWORK)) {
            (true, true) => "Your node shares block filters and keeps every block, so Dove syncs from it alone.".into(),
            (true, false) => format!("Your node is pruned: its filters are used along with {peers}, which send the blocks it no longer has."),
            (false, true) => format!("Your node doesn't share block filters, so they come from {peers}, which is slower; headers and blocks come from your node. {tip}"),
            (false, false) => format!("Your node is pruned and doesn't share block filters, so filters, and the blocks it no longer has, come from {peers}. {tip}"),
        }))
    }

    /// Where a wallet's first scan starts: its birthday's checkpoint, else
    /// [`anchor`].
    pub fn scan_from(&self) -> HashCheckpoint {
        self.birthday.and_then(|b| birthday_checkpoint(self.network, b)).unwrap_or_else(|| anchor(self.network))
    }

    /// Sync the wallet in `t`: the headers since its last sync (a wallet that
    /// never synced: since [`P2p::scan_from`], or, when it's `new_wallet`,
    /// only the tip), then the scan of their filters
    /// ([`crate::node::Node::sync`]) from your node where it has them, and
    /// other peers for the rest. When the wallet turns out to need more
    /// scripts, tested against blocks below those headers
    /// ([`crate::node::Node::needs_headers`]), again with the headers from
    /// [`P2p::scan_from`].
    pub fn sync(&self, t: &mut dyn SyncTarget, new_wallet: bool) -> Res<()> {
        if self.sync_from(t, new_wallet, None)? {
            self.sync_from(t, false, Some(self.scan_from()))?;
        }
        Ok(())
    }

    /// [`P2p::sync`] with the headers from `from`, else from
    /// [`P2p::header_start`]. True when the wallet needs headers from
    /// further back.
    fn sync_from(&self, t: &mut dyn SyncTarget, new_wallet: bool, from: Option<HashCheckpoint>) -> Res<bool> {
        // what your node offers: the scan takes from it what it can
        let own = match (&self.own, self.own_services()) {
            (Some(addr), Some(s)) => Some((addr.clone(), s?)),
            _ => None,
        };
        let via = match own.as_ref().map(|(_, s)| *s) {
            Some(s) if !s.has(ServiceFlags::COMPACT_FILTERS) => "no_filters",
            Some(s) if !s.has(ServiceFlags::NETWORK) => "pruned_node",
            _ => "",
        };
        let from = match from {
            Some(f) => f,
            None => self.header_start(t, new_wallet)?,
        };
        let headers = self.headers_kept(from, own.as_ref().map(|(_, s)| *s), via, t)?;
        let mut n = Node::from_peers(self.network, headers, &self.proxy_setting, own)?;
        if let Some(peers) = &self.direct {
            n = n.direct_peers(peers.clone());
        }
        n.via = via;
        (n.decoys, n.pace) = (self.decoys, self.pace);
        n.steps_before = HEADER_STEPS;
        n.start = Some(self.scan_from().height);
        n.new_wallet = new_wallet;
        n.sync(t)?;
        Ok(n.needs_headers.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Where the headers start: a few blocks before the last sync ended,
    /// to see a reorg of them. A wallet synced before the scan kept its
    /// state (by the earlier sync) starts at its tip, as tested with the
    /// scripts it has handed out.
    fn header_start(&self, t: &mut dyn SyncTarget, new_wallet: bool) -> Res<HashCheckpoint> {
        let mut from = None;
        t.with(&mut |w, s| {
            let tip = w.latest_checkpoint();
            if s.is_none() && tip.height() > 0 {
                let used = [w.derivation_index(bdk_wallet::KeychainKind::External), w.derivation_index(bdk_wallet::KeychainKind::Internal)];
                *s = Some(NodeScan { height: tip.height(), hash: tip.hash(), scripts: crate::node::wanted(used, [0, 0]), from: None, skipped: false });
            }
            from = Some(match s {
                // a creation date moved earlier than what was tested: the
                // headers from it, for the blocks before
                Some(scan) if !new_wallet && !scan.skipped && scan.from.is_some_and(|f| f > self.scan_from().height) => self.scan_from(),
                Some(scan) => {
                    let below = tip.iter().find(|c| c.height() > 0 && c.height() + 6 <= scan.height);
                    below.map_or(HashCheckpoint::new(scan.height, scan.hash), |c| HashCheckpoint::new(c.height(), c.hash()))
                }
                None if new_wallet => latest(self.network),
                None => self.scan_from(),
            });
            Ok(())
        })?;
        from.ok_or_else(|| "no wallet".to_string())
    }

    /// Whether block hashes are kept between syncs ([`HEADERS_FILE`]): in
    /// Private, the peer-to-peer network with no node of yours (whose own
    /// headers are quick to get).
    fn keeps_headers(&self) -> bool {
        self.peer.is_none() && self.direct.is_none() && crate::node::data_dir().is_some()
    }

    /// [`P2p::headers`], starting near the end of the kept ones when they
    /// reach back to `from`, and keeping the result for next time.
    fn headers_kept(&self, from: HashCheckpoint, own: Option<ServiceFlags>, via: &'static str, t: &mut dyn SyncTarget) -> Res<(u32, Vec<BlockHash>)> {
        if !self.keeps_headers() {
            return self.headers(from, own, via, t);
        }
        let kept = read_headers(self.network);
        // the kept ones from `from` on, without their last few (a reorg may
        // have replaced them since): fetched again with the newer ones
        let (start, mut hashes) = match &kept {
            Some((h0, hs)) if from.height >= *h0 && hs.get((from.height - h0) as usize) == Some(&from.hash) => {
                let end = h0 + hs.len() as u32 - 1;
                let k = end.saturating_sub(REFETCH).max(from.height);
                (HashCheckpoint::new(k, hs[(k - h0) as usize]), hs[(from.height - h0) as usize..(k - h0) as usize].to_vec())
            }
            _ => (from, vec![]),
        };
        let newer = from_kept_or_not(start, from, &mut hashes, |at| self.headers(at, own, via, t).map(|(_, h)| h))?;
        hashes.extend(newer);
        write_headers(self.network, kept, from.height, &hashes);
        Ok((from.height, hashes))
    }

    /// The block hashes from `from` to the tip, from a headers-only node,
    /// telling `t` how far it is. `own` is what your own node offers.
    fn headers(&self, from: HashCheckpoint, own: Option<ServiceFlags>, via: &'static str, t: &mut dyn SyncTarget) -> Res<(u32, Vec<BlockHash>)> {
        let builder = self.header_node(from, own);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<Heard>();
        let tip = tip_estimate(self.network).max(from.height + 1);
        let route = if self.own.is_some() && self.local { Route::Direct } else { self.route };
        let progress = |step: &'static str, number: u8, height: u32, peers: u8| {
            let pct = (height.saturating_sub(from.height) as u64 * 100 / (tip - from.height) as u64).min(99) as u32;
            Progress {
                step,
                percent: (step == "connecting" || height < tip).then_some(pct as u8),
                height,
                first: false,
                number,
                steps: HEADER_STEPS + 1,
                overall: (HEADER_SHARE * pct / 100) as u8,
                peers,
                peers_needed: 1,
                via: if self.own.is_some() { "" } else { via },
                route,
                fetching: None,
                peer_filters: false,
            }
        };
        std::thread::scope(|sc| {
            let st = stop.clone();
            sc.spawn(move || {
                let done = runtime().and_then(|rt| rt.block_on(follow(builder, from, tx.clone(), st)));
                let _ = tx.send(Heard::Done(done));
            });
            let mut peers = 0u8;
            let began = Instant::now();
            let mut reached: Option<Duration> = None;
            t.progress(progress("connecting", 1, from.height, 0));
            loop {
                match rx.recv_timeout(Duration::from_millis(300)) {
                    Ok(Heard::Peer) => {
                        reached.get_or_insert(began.elapsed());
                        peers = peers.saturating_add(1);
                        t.progress(progress("connecting", 1, from.height, peers.min(1)));
                    }
                    Ok(Heard::Height(h)) => t.progress(progress("headers", 2, h, peers.min(1))),
                    Ok(Heard::Done(r)) => {
                        if let Ok((tip, _)) = &r {
                            let reached = reached.map_or("no peer".into(), |d| format!("a peer in {d:.1?}"));
                            eprintln!("companion: headers {}..={tip} in {:.1?} ({reached})", from.height, began.elapsed());
                        }
                        return match r {
                            Err(_) if t.stopped() => Err(STOPPED.into()),
                            Err(e) if e == NO_PEERS && self.own.is_some() => Err(format!("Your node at {} didn't send block headers. Is it on?", self.own.as_deref().unwrap_or(""))),
                            Err(e) if e == NO_PEERS => Err(match route {
                                Route::Tor => "Couldn't find peers over Tor. Try again in a minute.".into(),
                                Route::Proxy => "Couldn't find peers through your proxy. Is it running?".into(),
                                Route::Direct => "Couldn't find peers. Check your internet connection.".into(),
                            }),
                            r => r,
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if t.stopped() {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err("the header sync stopped unexpectedly".into()),
                }
            }
        })
    }

    /// A node that follows headers only, from `start`, until it's at the tip.
    async fn with_node<T, F, Fut>(&self, f: F) -> Res<T>
    where
        F: FnOnce(Requester, HashCheckpoint, Vec<BlockHash>) -> Fut,
        Fut: std::future::Future<Output = Res<T>>,
    {
        let start = self.start.unwrap_or_else(|| anchor(self.network));
        let own = self.own_services().transpose()?;
        let (node, client) = self.header_node(start, own).build();
        let bip157::Client { requester, info_rx, warn_rx, mut event_rx } = client;
        tokio::spawn(log(info_rx, warn_rx));
        let running = tokio::spawn(node.run());
        let synced = tokio::time::timeout(CALL_TIMEOUT, async {
            while let Some(event) = event_rx.recv().await {
                if let Event::FiltersSynced(s) = event {
                    return Some(s);
                }
            }
            None
        })
        .await;
        let result = match synced {
            Ok(Some(s)) => f(requester.clone(), s.tip(), s.recent_history().values().rev().map(|h| h.block_hash()).collect()).await,
            Ok(None) => Err("the node stopped: no peers".into()),
            Err(_) => Err("no answer from the network in time".into()),
        };
        let _ = requester.shutdown();
        let _ = running.await;
        result
    }

    /// Send to peers; done once one of them has asked for the transaction.
    pub fn broadcast(&self, tx: &Transaction) -> Res<Txid> {
        let tx = tx.clone();
        block_on(self.with_node(|r, _, _| async move {
            tokio::time::timeout(CALL_TIMEOUT, r.submit_package(tx.clone()))
                .await
                .map_err(|_| "no peer took the transaction in time".to_string())?
                .map_err(err)?;
            Ok(tx.compute_txid())
        }))
    }

    /// Rough rates from what the last three blocks paid on average (sat/vB).
    /// No mempool here, so this lags when fees move fast.
    pub fn fee_rates(&self) -> Res<FeeRates> {
        // before the first sync a node would fetch years of headers first
        if self.start.is_none() {
            return Err("no fee estimates before the first sync".into());
        }
        block_on(self.with_node(|r, _, recent| async move {
            let mut rates = Vec::new();
            for hash in recent.into_iter().take(3) {
                let rate = r.average_fee_rate(hash).await.map_err(err)?;
                rates.push(rate.to_sat_per_kwu() as f64 / 250.0);
            }
            if rates.is_empty() {
                return Err("no fee estimates".into());
            }
            rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
            // 0.1 sat/vB is what current nodes relay, as for your own Core
            let round = |r: f64| (r.max(0.1) * 10.0).ceil() / 10.0;
            let (slow, normal, fast) = (rates[0], rates[rates.len() / 2], rates[rates.len() - 1]);
            Ok(FeeRates { fast: round(fast), normal: round(normal), slow: round(slow) })
        }))
    }
}

/// Run a headers-only node to the tip, collecting the hash of every block
/// from `from` on (a reorg replaces those it took off the chain), and tell
/// `tx` of peers and heights. Setting `stop` ends it with [`STOPPED`].
async fn follow(builder: NodeBuilder, from: HashCheckpoint, tx: std::sync::mpsc::Sender<Heard>, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Res<(u32, Vec<BlockHash>)> {
    let (node, client) = builder.build();
    let bip157::Client { requester, mut info_rx, mut warn_rx, mut event_rx } = client;
    let running = tokio::spawn(node.run());
    let mut chain: BTreeMap<u32, BlockHash> = BTreeMap::new();
    chain.insert(from.height, from.hash);
    let synced = tokio::time::timeout(SYNC_TIMEOUT, async {
        loop {
            tokio::select! {
                e = event_rx.recv() => match e {
                    Some(Event::ChainUpdate(BlockHeaderChanges::Connected(h))) => {
                        chain.insert(h.height, h.header.block_hash());
                    }
                    Some(Event::ChainUpdate(BlockHeaderChanges::Reorganized { accepted, reorganized })) => {
                        for h in reorganized {
                            chain.remove(&h.height);
                        }
                        for h in accepted {
                            chain.insert(h.height, h.header.block_hash());
                        }
                    }
                    Some(Event::FiltersSynced(s)) => return Ok(s.tip()),
                    Some(_) => {}
                    None => return Err(NO_PEERS.to_string()),
                },
                Some(i) = info_rx.recv() => match i {
                    bip157::Info::SuccessfulHandshake => drop(tx.send(Heard::Peer)),
                    bip157::Info::NewChainHeight(h) => {
                        if h % 10_000 == 0 {
                            eprintln!("p2p: headers at {h}");
                        }
                        let _ = tx.send(Heard::Height(h));
                    }
                    i => eprintln!("p2p: {i}"),
                },
                Some(w) = warn_rx.recv() => eprintln!("p2p warning: {w}"),
                _ = tokio::time::sleep(Duration::from_millis(300)) => {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(STOPPED.to_string());
                    }
                }
            }
        }
    })
    .await;
    let _ = requester.shutdown();
    let _ = running.await;
    let tip = synced.map_err(|_| "no answer from the network in time".to_string())??;
    let hashes: Vec<BlockHash> = (from.height..=tip.height).map_while(|h| chain.get(&h).copied()).collect();
    if hashes.len() != (tip.height - from.height + 1) as usize || hashes.last() != Some(&tip.hash) {
        return Err("the block headers came with a gap".into());
    }
    Ok((from.height, hashes))
}

/// Where the node's header chain starts: the wallet's last synced block, so
/// it fetches only a few headers; a wallet that never synced starts from
/// the network's first block.
pub fn broadcast_start(wallet: &Wallet) -> HashCheckpoint {
    let tip = wallet.latest_checkpoint();
    if tip.height() > 0 {
        HashCheckpoint::new(tip.height(), tip.hash())
    } else {
        HashCheckpoint::from_genesis(wallet.network())
    }
}

/// Send `tx` to peers; done once one of them has asked for it, as most
/// wallets count it. A peer asks for any transaction it hears of, so one
/// that nodes drop (a fee below what some accept, a coin already spent)
/// still counts as sent and shows as pending until it confirms or is
/// replaced (Speed up). There's no reliable check before: peers don't say
/// why they drop one, and kyoto gives only the highest minimum fee among
/// them, which an older node (1 sat/vB) sets above what most relay.
/// `proxy` is the built-in Tor's SOCKS5 address (every connection gets a
/// circuit of its own); start from [`broadcast_start`]. `step` hears
/// "peers" (looking for one to take it), then "taken" (one asked for it).
pub fn broadcast(
    network: Network,
    start: HashCheckpoint,
    proxy: Option<SocketAddr>,
    tx: &Transaction,
    step: impl Fn(&'static str) + Send + 'static,
) -> Res<Txid> {
    let tx = tx.clone();
    // on a thread of its own: the node's runtime can't start inside the
    // caller's (Tauri runs commands on a tokio runtime)
    std::thread::spawn(move || send(network, start, proxy, tx, step)).join().map_err(|_| "the broadcast stopped unexpectedly".to_string())?
}

fn send(network: Network, start: HashCheckpoint, proxy: Option<SocketAddr>, tx: Transaction, step: impl Fn(&'static str)) -> Res<Txid> {
    let txid = tx.compute_txid();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(err)?;
    rt.block_on(async move {
        // every peer that connects while it's waiting is told of it: two
        // spread it further than one
        let mut b = NodeBuilder::new(network)
            .response_timeout(Duration::from_secs(10))
            .required_peers(2)
            .chain_state(ChainState::Checkpoint(start))
            .headers_only_sync();
        if let Some(proxy) = proxy {
            b = b
                .socks5_proxy(Socks5Proxy::new(proxy))
                .handshake_timeout(PROXY_CONNECT_TIMEOUT)
                .add_peers(seed_peers(network, &format!("socks5://{proxy}")).into_iter().map(TrustedPeer::from_ip));
        }
        let (node, client) = b.build();
        let bip157::Client { requester: r, info_rx, warn_rx, event_rx: _events } = client;
        tokio::spawn(log(info_rx, warn_rx));
        let running = tokio::spawn(node.run());
        let result = async {
            step("peers");
            // queued until a peer is connected
            tokio::time::timeout(SEND_TIMEOUT, r.submit_package(tx.clone()))
                .await
                .map_err(|_| "No peer took it in time. Try Broadcast again in a few minutes.".to_string())?
                .map_err(err)?;
            step("taken");
            Ok(txid)
        }
        .await;
        let _ = r.shutdown();
        let _ = running.await;
        result
    })
}

fn runtime() -> Res<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(err)
}

/// Runs `fut` to its end on a runtime of its own, on a thread of its own.
/// Tauri runs commands on a tokio runtime, and starting another runtime on
/// one of its threads panics: the command then never answered, and a sync
/// sat at "Finding peers: 0 of 2" for good.
fn block_on<T: Send>(fut: impl std::future::Future<Output = Res<T>> + Send) -> Res<T> {
    std::thread::scope(|s| {
        s.spawn(|| runtime()?.block_on(fut)).join().map_err(|_| "the network task stopped unexpectedly".to_string())?
    })
}

/// Roughly the chain's height now, at one block per ten minutes from a
/// known block: only for progress before the headers say. Mainnet from the
/// 2024 halving (from its genesis it'd be 4% short); test networks from
/// their genesis, where testnet's bursts of blocks make it rougher.
fn tip_estimate(network: Network) -> u32 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (height, time) = match network {
        Network::Bitcoin => (840_000, 1_713_571_767),
        n => (0, bdk_wallet::bitcoin::constants::genesis_block(n).header.time as u64),
    };
    height + (now.saturating_sub(time) / 600) as u32
}

/// How far a sync is. Its steps in order: `connecting` to peers, `headers`
/// (block headers, from the peer-to-peer network), then the scan: `checking`
/// (each block's filter for the wallet's payments, then the blocks that
/// match: `fetching` says how many of those have come from other peers),
/// with `connecting` again when filters come from other peers, and
/// `mempool` (`bitcoind://`). `percent` is the
/// step's, none when the chain turned out longer than [`tip_estimate`]
/// guessed (then `height` says how far it is); `overall` the whole sync's,
/// for an estimate of the time left. `first`: the wallet's first sync.
#[derive(serde::Serialize, Clone, Copy, Debug, PartialEq)]
pub struct Progress {
    pub step: &'static str,
    pub percent: Option<u8>,
    pub height: u32,
    pub first: bool,
    /// which step this is, from 1, of how many
    pub number: u8,
    pub steps: u8,
    pub overall: u8,
    pub peers: u8,
    pub peers_needed: u8,
    /// why other peers stand in for your own node: "" (they don't, or
    /// there's none), "no_filters" (a `p2p://` node that doesn't share
    /// filters), "pruned_node" (a pruned `p2p://` node that does),
    /// "no_index" (a `bitcoind://` node with no filter index),
    /// "no_index_pruned" (the same, pruned), or "pruned":
    /// they send the blocks a `bitcoind://` node has pruned
    pub via: &'static str,
    /// how those peers are reached
    pub route: Route,
    /// while `checking`: blocks that match, fetched from other peers so far,
    /// of how many (their filters are checked; the blocks are read next)
    pub fetching: Option<[u32; 2]>,
    /// while `checking`: the filters come from other peers, downloaded as
    /// it goes, which is most of its time
    pub peer_filters: bool,
}

async fn log(mut info: bip157::Receiver<bip157::Info>, mut warn: bip157::Receiver<bip157::Warning>) {
    loop {
        tokio::select! {
            i = info.recv() => match i {
                Some(i) => eprintln!("p2p: {i}"),
                None => break,
            },
            w = warn.recv() => match w {
                Some(w) => eprintln!("p2p warning: {w}"),
                None => break,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kept block hashes: read back as written, a later sync's added at the
    /// end, one that starts lower replacing them, and one that disagrees
    /// (a reorg) replacing its part.
    #[test]
    fn block_hashes_are_kept_and_joined() {
        let dir = std::env::temp_dir().join(format!("companion-headers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("headers-test.bin");
        let h = |i: u32| BlockHash::hash(&i.to_le_bytes());
        let range = |a: u32, b: u32| (a..=b).map(h).collect::<Vec<_>>();
        write_headers_at(&path, None, 100, &range(100, 199));
        assert_eq!(read_headers_at(&path), Some((100, range(100, 199))));
        // a later sync, from a few below the end: only the new end is added
        let kept = read_headers_at(&path);
        write_headers_at(&path, kept, 194, &range(194, 250));
        assert_eq!(read_headers_at(&path), Some((100, range(100, 250))));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8 + 151 * 32);
        // from lower down: those replace them
        let kept = read_headers_at(&path);
        write_headers_at(&path, kept, 50, &range(50, 260));
        assert_eq!(read_headers_at(&path), Some((50, range(50, 260))));
        // a reorg: fetched from 240, where they agree; from 255 on, other blocks
        let kept = read_headers_at(&path);
        let other: Vec<BlockHash> = (255..=270).map(|i| BlockHash::hash(&(i + 1_000_000u32).to_le_bytes())).collect();
        write_headers_at(&path, kept, 240, &[range(240, 254), other.clone()].concat());
        let (h0, all) = read_headers_at(&path).unwrap();
        assert_eq!((h0, all.len()), (50, 221));
        assert_eq!((all[204], all[205]), (h(254), other[0]));
        // a file that isn't ours
        std::fs::write(&path, b"nonsense").unwrap();
        assert_eq!(read_headers_at(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Headers that fail from the kept ones (a deeper reorg) come again from
    /// the wallet's checkpoint, without the kept ones; a stopped sync, or
    /// one that started there anyway, isn't tried again.
    #[test]
    fn headers_from_kept_ones_that_fail_come_from_the_wallets_checkpoint() {
        let h = |i: u32| BlockHash::hash(&i.to_le_bytes());
        let (from, start) = (HashCheckpoint::new(100, h(100)), HashCheckpoint::new(150, h(150)));
        let mut asked = vec![];
        let mut hashes = vec![h(100), h(101)];
        let got = from_kept_or_not(start, from, &mut hashes, |at| {
            asked.push(at.height);
            if at.height == 150 { Err("doesn't connect".into()) } else { Ok(vec![h(100), h(101), h(102)]) }
        });
        assert_eq!((got.unwrap().len(), hashes.len(), asked), (3, 0, vec![150, 100]));

        let mut hashes = vec![h(100)];
        let mut asked = 0;
        let got = from_kept_or_not(start, from, &mut hashes, |_| {
            asked += 1;
            Err(STOPPED.into())
        });
        assert_eq!((got.unwrap_err(), hashes.len(), asked), (STOPPED.to_string(), 1, 1));
        let mut asked = 0;
        let got = from_kept_or_not(from, from, &mut vec![], |_| {
            asked += 1;
            Err("no peers".into())
        });
        assert!(got.is_err() && asked == 1);
    }

    /// With Tor on, a node named by a local name is looked up on this
    /// computer (Tor can't), so it's dialed at its local address, directly;
    /// another name is left for the proxy to look up.
    #[test]
    fn a_local_node_name_is_looked_up_here() {
        let p = P2p::new(Network::Regtest, "localhost:18444", "socks5://127.0.0.1:9050").unwrap();
        let peer = format!("{:?}", p.peer.unwrap());
        assert!(peer.contains("Addr(") && (peer.contains("127.0.0.1") || peer.contains("Ipv6")), "{peer}");
        let p = P2p::new(Network::Regtest, "node.example.com:18444", "socks5://127.0.0.1:9050").unwrap();
        assert!(format!("{:?}", p.peer.unwrap()).contains("Hostname(\"node.example.com\")"));
        let gone = P2p::new(Network::Regtest, "no-such-node-here.local:18444", "socks5://127.0.0.1:9050");
        assert!(gone.is_err_and(|e| e.contains("Can't find no-such-node-here.local")));
    }

    /// A wallet and its scan state, for a sync in a test.
    struct T {
        w: Wallet,
        scan: Option<NodeScan>,
        steps: Vec<Progress>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl SyncTarget for T {
        fn with(&mut self, f: &mut dyn FnMut(&mut Wallet, &mut Option<NodeScan>) -> Res<()>) -> Res<()> {
            f(&mut self.w, &mut self.scan)
        }
        fn save(&mut self) -> Res<()> {
            Ok(())
        }
        fn progress(&mut self, p: Progress) {
            self.steps.push(p);
        }
        fn stop(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
            self.stop.clone()
        }
    }

    fn target(network: Network) -> T {
        let desc = "wpkh([9122d9e0/84'/1'/0']tpubDCYVtmaSaDzTxcgvoP5AHZNbZKZzrvoNH9KARep88vESc6MxRqAp4LmePc2eeGX6XUxBcdhAmkthWTDqygPz2wLAyHWisD299Lkdrj5egY6/<0;1>/*)";
        let w = Wallet::create_from_two_path_descriptor(desc.to_string()).network(network).create_wallet_no_persist().unwrap();
        T { w, scan: None, steps: vec![], stop: Default::default() }
    }

    /// A listener that counts who connects to it and hangs up on them.
    fn counting() -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, seen) = (listener.local_addr().unwrap(), std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let n = seen.clone();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(s);
            }
        });
        (addr, seen)
    }

    /// Your own node that can't be reached is an error that says so: no
    /// other peer is looked up or dialed in its place.
    #[test]
    fn an_unreachable_own_node_is_an_error() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (proxy, seen) = counting();
        let (other, dialed) = counting();
        let mut p = P2p::new(Network::Regtest, &closed.to_string(), &format!("socks5://{proxy}")).unwrap().other_peers(vec![other.to_string()]);
        p.start = Some(HashCheckpoint::from_genesis(Network::Regtest));
        let said = format!("Can't reach your node at {closed}");
        let e = p.sync(&mut target(Network::Regtest), false).unwrap_err();
        assert!(e.starts_with(&said), "{e}");
        let e = p.fee_rates().unwrap_err();
        assert!(e.starts_with(&said), "{e}");
        assert_eq!((seen.load(std::sync::atomic::Ordering::SeqCst), dialed.load(std::sync::atomic::Ordering::SeqCst)), (0, 0));
    }

    /// A node that offers v2 but fails at it gives its headers over v1, as it
    /// answers [`P2p::own_services`]; v2 is tried first.
    #[test]
    fn headers_fall_back_to_v1_when_v2_fails() {
        let offers = ServiceFlags::NETWORK | ServiceFlags::P2P_V2;
        let (node, v2_tries) = crate::node::tests::v1_peer(Network::Regtest.into(), offers);
        let p = P2p::new(Network::Regtest, &node, "").unwrap();
        let own = p.own_services().unwrap().unwrap();
        assert!(own.has(ServiceFlags::P2P_V2));
        let start = HashCheckpoint::from_genesis(Network::Regtest);
        let got = p.headers(start, Some(own), "", &mut target(Network::Regtest));
        assert_eq!(got, Ok((0, vec![start.hash])));
        // once for what it offers, once for the headers
        assert_eq!(v2_tries.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Headers come from your own node alone, pruned or not, and directly
    /// when it's at a local address: no other peer, and no proxy, is asked.
    #[test]
    fn headers_come_from_your_own_node_even_when_its_pruned() {
        use std::sync::atomic::Ordering::SeqCst;
        for offers in [ServiceFlags::NETWORK, ServiceFlags::NETWORK_LIMITED] {
            let ((proxy, proxied), (node, asked), (other, dialed)) = (counting(), counting(), counting());
            let p = P2p::new(Network::Regtest, &node.to_string(), &format!("socks5://{proxy}")).unwrap().other_peers(vec![other.to_string()]);
            let mut t = target(Network::Regtest);
            let e = p.headers(HashCheckpoint::from_genesis(Network::Regtest), Some(offers), "pruned_node", &mut t).unwrap_err();
            assert!(e.starts_with("Your node at "), "{e}");
            assert!(asked.load(SeqCst) > 0);
            assert_eq!((dialed.load(SeqCst), proxied.load(SeqCst)), (0, 0));
            assert!(t.steps.iter().all(|s| s.route == Route::Direct && s.via.is_empty()), "{:?}", t.steps);
        }
    }

    /// Against signet's real peers: `cargo test p2p -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn p2p_syncs_signet() {
        let mut p = P2p::new(Network::Signet, "", "").unwrap();
        let mut t = target(Network::Signet);
        let started = std::time::Instant::now();
        p.sync(&mut t, false).unwrap();
        eprintln!(
            "synced in {:?}: tip {}, {} txs, balance {}",
            started.elapsed(),
            t.w.latest_checkpoint().height(),
            t.w.transactions().count(),
            t.w.balance().total()
        );
        // again, from where it ended: only new blocks
        let txs = t.w.transactions().count();
        let started = std::time::Instant::now();
        p.sync(&mut t, false).unwrap();
        eprintln!("synced again in {:?}", started.elapsed());
        assert!(t.w.transactions().count() >= txs);
        p.start = start_for(&t.w);
        eprintln!("fee node starts at {:?}", p.start);
        eprintln!("fees {:?}", p.fee_rates().unwrap());
    }

    /// Headers only, from a known signet block: `cargo test p2p -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn p2p_fee_rates_signet() {
        let mut p = P2p::new(Network::Signet, "", "").unwrap();
        p.start = Some(HashCheckpoint::try_from((194932, "0000014197afc2080256e22cb07ade59fbc1f9360a424ea97f55b38df43c7f08".to_string())).unwrap());
        let t = std::time::Instant::now();
        let fees = p.fee_rates().unwrap();
        eprintln!("fees {fees:?} in {:?}", t.elapsed());
        assert!(fees.slow <= fees.normal && fees.normal <= fees.fast);
    }

    /// The same over the built-in Tor: `cargo test p2p_over_tor -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn p2p_over_tor_signet() {
        let dir = std::env::temp_dir().join("dove-tor-test");
        crate::tor::set_dir(dir);
        let t = std::time::Instant::now();
        let proxy = crate::tor::proxy().unwrap();
        eprintln!("tor up at {proxy} in {:?}", t.elapsed());
        let mut p = P2p::new(Network::Signet, "", &format!("socks5://{proxy}")).unwrap();
        p.start = Some(HashCheckpoint::try_from((194932, "0000014197afc2080256e22cb07ade59fbc1f9360a424ea97f55b38df43c7f08".to_string())).unwrap());
        let t = std::time::Instant::now();
        let fees = p.fee_rates().unwrap();
        eprintln!("fees over tor {fees:?} in {:?}", t.elapsed());
    }

    /// A new wallet skips the scan: `cargo test p2p_new_wallet -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn p2p_new_wallet_signet() {
        let p = P2p::new(Network::Signet, "", "").unwrap();
        let mut t = target(Network::Signet);
        let started = std::time::Instant::now();
        // a scan of past blocks, stopped ("this wallet is new")
        let s = t.stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(5));
            s.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert_eq!(p.sync(&mut t, false).unwrap_err(), STOPPED);
        eprintln!("stopped after {:?}", started.elapsed());
        t.stop.store(false, std::sync::atomic::Ordering::Relaxed);
        p.sync(&mut t, true).unwrap();
        eprintln!(
            "new wallet ready in {:?}: tip {}, {} txs, {} progress events, checking any: {}",
            started.elapsed(),
            t.w.latest_checkpoint().height(),
            t.w.transactions().count(),
            t.steps.len(),
            t.steps.iter().any(|p| p.step == "checking")
        );
        // this wallet has history, but a new wallet's past isn't scanned
        assert_eq!(t.w.transactions().count(), 0);
        assert!(t.w.latest_checkpoint().height() > 300_000);
    }

    /// Tauri runs commands on a tokio runtime: a sync and fee rates from
    /// there must end, not panic on starting a runtime of their own (a
    /// panicked sync never answered, and Activity sat at "Finding peers").
    /// A sync stopped at once ends STOPPED; regtest has no peers to find,
    /// so fee rates end in an error.
    #[test]
    fn sync_and_fee_rates_inside_a_runtime() {
        let mut p = P2p::new(Network::Regtest, "", "").unwrap();
        p.start = Some(HashCheckpoint::from_genesis(Network::Regtest));
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut t = target(Network::Regtest);
            t.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(p.sync(&mut t, false).err().as_deref(), Some(STOPPED));
            assert!(p.fee_rates().is_err());
        });
    }

    /// The checkpoints are mainnet blocks every 10,000, in order, with the
    /// proof of work a mainnet block has (at least 16 leading zero digits).
    #[test]
    fn checkpoints_look_like_mainnet_blocks() {
        for (i, (height, hash, time)) in MAINNET_CHECKPOINTS.iter().enumerate() {
            assert_eq!(*height, 490_000 + 10_000 * i as u32);
            assert!(hash.len() == 64 && hash.starts_with("0000000000000000"), "{height}");
            assert!(i == 0 || *time > MAINNET_CHECKPOINTS[i - 1].2);
        }
        assert!(MAINNET_CHECKPOINTS.len() >= 48);
    }

    /// A birthday starts the scan at the last checkpoint a day or more
    /// before it; before the first one, or off mainnet, it changes nothing.
    #[test]
    fn birthday_picks_the_checkpoint_before() {
        let (h, _, t) = MAINNET_CHECKPOINTS[10];
        assert_eq!(birthday_checkpoint(Network::Bitcoin, t + BIRTHDAY_MARGIN_S).unwrap().height, h);
        assert_eq!(birthday_checkpoint(Network::Bitcoin, t + BIRTHDAY_MARGIN_S - 1).unwrap().height, h - 10_000);
        assert!(birthday_checkpoint(Network::Bitcoin, 1_500_000_000).is_none());
        assert!(birthday_checkpoint(Network::Signet, t + BIRTHDAY_MARGIN_S).is_none());
        let mut p = P2p::new(Network::Bitcoin, "", "").unwrap();
        assert_eq!(p.scan_from(), anchor(Network::Bitcoin));
        p.birthday = Some(u64::MAX / 2);
        assert_eq!(p.scan_from().height, MAINNET_CHECKPOINTS.last().unwrap().0);
    }

    /// Without the built-in Tor running there's no lookup over it, regtest
    /// has no seeds, and a proxy that isn't there gives none.
    #[test]
    fn no_seed_lookup_without_a_way_to_look() {
        assert!(seed_peers(Network::Regtest, "").is_empty());
        assert!(dns_seeds(Network::Bitcoin).len() >= 6);
        assert!(seed_peers(Network::Bitcoin, "socks5://127.0.0.1:1").is_empty());
    }

    /// The tip estimate for progress is past known blocks and not far off.
    #[test]
    fn tip_estimate_is_after_known_blocks() {
        let main = tip_estimate(Network::Bitcoin);
        assert!(main > 925_000 && main < 2_000_000, "{main}");
        assert!(tip_estimate(Network::Signet) > 194_932);
    }

    /// Tauri runs commands on a tokio runtime; a broadcast from there must
    /// fail or succeed, not panic on starting its own. Regtest has no peers
    /// to find, so it ends in an error.
    #[test]
    fn broadcast_inside_a_runtime() {
        use bdk_wallet::bitcoin::{absolute::LockTime, transaction::Version};
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![], output: vec![] };
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let r = rt.block_on(async { broadcast(Network::Regtest, HashCheckpoint::from_genesis(Network::Regtest), None, &tx, |_| {}) });
        assert!(r.is_err());
    }
}
