//! VOID bootstrap / seed / relay node.
//!
//! E2EE chat payload is opaque. Circuit relay still sees one-hop metadata.
//! VOID_ONION_v1: clients wrap live chat through 1, 2, or 3 of these nodes
//! (one node → one hop; two nodes → both; three or more → three random).
//! Default logs do not print client PeerIds or remote IPs. The TCP stack
//! on the host can still see connections; this process does not persist
//! a who-connected list. `known_nodes` is sealed (AEAD) so it cannot be
//! casually edited as JSON.
//!
//! At startup the node:
//!   1. asks the operator (via stdin) for the IP[:port] of another VOID
//!      seed to join. Empty input means "standalone" -- the node still
//!      runs as a libp2p bootstrap + a VOID-SEED/v1 server, but it does
//!      not try to fetch peers from anyone;
//!   2. if an address is given, performs the encrypted VOID-SEED/v1
//!      handshake (Noise-XX-like, X25519+ChaCha20-Poly1305+Ed25519,
//!      Perfect Forward Secrecy, mutual auth) with the remote, swaps
//!      peer lists, stores them in known_nodes.json and seeds the
//!      libp2p Kademlia routing table with their multiaddrs;
//!   3. starts the libp2p swarm (TCP/UDP-QUIC on LISTEN_PORT) and the
//!      VOID-SEED/v1 listener (TCP on SEED_PORT) so other nodes can
//!      bootstrap from us in turn.

mod rr_codec;
mod i18n;
mod kad_store;
mod node_prekeys;
mod onion;
mod relay_mailbox;
mod seal;
mod port_pub;
mod seed_client;
mod seed_protocol;
mod seed_server;
mod state;
mod storage;

use futures::StreamExt;
use libp2p::{
    autonat, identify, identity, kad, noise, ping, relay,
    multiaddr::Protocol,
    swarm::{dial_opts::DialOpts, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol,
};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tracing::info;

use void_frames::protocol::{
    decode_v2_mailbox, wrap_mailbox_reply, OnionHopHint, V1Packet, HELLO_CAP_CBOR,
};
use void_envelope::offline_mail::OfflineEnvelope;
use void_envelope::queue_mail;
use crate::node_prekeys::PrekeyDir;
use crate::i18n::Lang;
use crate::relay_mailbox::RelayMailbox;
use crate::seed_protocol::SeedEntry;
use crate::state::AppState;
use crate::storage::NodesStore;

const IDENTITY_FILE: &str = "bootstrap_peer.key";
const NODES_FILE: &str = "known_nodes.json";
const LANG_FILE: &str = "void.lang";
const IDENTIFY_PROTOCOL_VERSION: &str = "/void/v1";
const IDENTIFY_AGENT_VERSION: &str = seed_protocol::AGENT_VERSION;
const CHAT_PROTOCOL: &str = "/void/chat/1.0.0";

fn load_or_create_keypair(path: &Path) -> Result<identity::Keypair, Box<dyn Error + Send + Sync>> {
    if path.exists() {
        let buf = std::fs::read(path)?;
        let kp = identity::Keypair::from_protobuf_encoding(&buf)
            .map_err(|e| format!("bootstrap_peer.key: {e}"))?;
        Ok(kp)
    } else {
        let kp = identity::Keypair::generate_ed25519();
        std::fs::write(path, kp.to_protobuf_encoding()?)?;
        tracing::info!(
            "new key generated; back up {} -- the multiaddr depends on it",
            path.display()
        );
        Ok(kp)
    }
}

#[derive(NetworkBehaviour)]
struct BootBehaviour {
    identify: identify::Behaviour,
    kad: kad::Behaviour<kad_store::VoidKadStore>,
    relay: relay::Behaviour,
    relay_client: relay::client::Behaviour,
    autonat: autonat::Behaviour,
    ping: ping::Behaviour,
    /// Store-and-forward офлайн-почты для VOID-клиентов (E2EE-конверты opaque).
    request_response: libp2p::request_response::Behaviour<rr_codec::ChatCodec>,
}

/// Reads one line from stdin without blocking the tokio runtime.
async fn prompt_line(question: &str) -> String {
    let q = question.to_string();
    tokio::task::spawn_blocking(move || {
        use std::io::{self, BufRead, Write};
        print!("{q}");
        io::stdout().flush().ok();
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
        line.trim().to_string()
    })
    .await
    .unwrap_or_default()
}

fn parse_join_seed_env(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("isolated")
        || trimmed.eq_ignore_ascii_case("none")
    {
        String::new()
    } else {
        trimmed.to_string()
    }
}

async fn resolve_join_seed(lang: Lang, seed_port: u16) -> String {
    if let Ok(raw) = std::env::var("VOID_JOIN_SEED") {
        return parse_join_seed_env(&raw);
    }
    if !stdin_is_terminal() {
        return parse_join_seed_env(&prompt_line("").await);
    }
    let question = lang.join_prompt(seed_port);
    let answer = parse_join_seed_env(&prompt_line(&question).await);
    println!();
    answer
}

fn enable_utf8_stdio() {
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
            fn SetConsoleCP(wCodePageID: u32) -> i32;
        }
        const UTF8: u32 = 65001;
        SetConsoleOutputCP(UTF8);
        SetConsoleCP(UTF8);
    }
}

fn load_saved_lang() -> Option<Lang> {
    std::fs::read_to_string(LANG_FILE)
        .ok()
        .and_then(|s| Lang::parse(&s))
}

fn save_lang(lang: Lang) {
    let _ = std::fs::write(LANG_FILE, lang.code());
}

fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

async fn prompt_language() -> Lang {
    if let Ok(v) = std::env::var("VOID_LANG") {
        if let Some(lang) = Lang::parse(&v) {
            println!("{}", lang.selected());
            return lang;
        }
    }
    let saved = load_saved_lang();
    if !stdin_is_terminal() {
        let lang = saved.unwrap_or(Lang::En);
        println!("{}", lang.selected());
        return lang;
    }
    println!();
    loop {
        let prompt = match saved {
            Some(s) => s.choose_prompt_with_default(),
            None => Lang::choose_prompt().to_string(),
        };
        let raw = prompt_line(&prompt).await;
        if raw.is_empty() {
            if let Some(lang) = saved {
                println!("{}", lang.selected());
                return lang;
            }
        println!("{}", Lang::En.invalid_language());
            continue;
        }
        if let Some(lang) = Lang::parse(&raw) {
            save_lang(lang);
            println!("{}", lang.selected());
            return lang;
        }
        println!("{}", Lang::En.invalid_language());
    }
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
        if let Some(h) = rest.strip_suffix(']') {
            return (h.to_string(), default_port);
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p)) = s.split_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
    }
    (s.to_string(), default_port)
}

/// Convert a SeedEntry into a libp2p Multiaddr (TCP-based) suitable for `dial()`.
fn entry_to_multiaddr(e: &SeedEntry) -> Option<(PeerId, Multiaddr)> {
    if e.libp2p_port == 0 || e.peer_id_b58.is_empty() || e.host.is_empty() {
        return None;
    }
    let pid = PeerId::from_str(&e.peer_id_b58).ok()?;
    let host_part = if e.host.parse::<std::net::Ipv4Addr>().is_ok() {
        format!("/ip4/{}", e.host)
    } else if e.host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("/ip6/{}", e.host)
    } else {
        format!("/dns4/{}", e.host)
    };
    let addr_str = format!("{host_part}/tcp/{}/p2p/{}", e.libp2p_port, pid);
    let addr: Multiaddr = addr_str.parse().ok()?;
    Some((pid, addr))
}

fn tcp_port_from_multiaddr(ma: &Multiaddr) -> Option<u16> {
    ma.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
        _ => None,
    })
}

fn dial_peer_best_effort(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    peer_id: PeerId,
    addrs: Vec<Multiaddr>,
) {
    if addrs.is_empty() {
        return;
    }
    let opts = DialOpts::peer_id(peer_id)
        .condition(libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing)
        .addresses(addrs)
        .build();
    let _ = swarm.dial(opts);
}

fn group_seed_entries(entries: &[SeedEntry]) -> HashMap<PeerId, Vec<Multiaddr>> {
    let mut grouped: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    for entry in entries {
        if let Some((pid, addr)) = entry_to_multiaddr(entry) {
            grouped.entry(pid).or_default().push(addr);
        }
    }
    grouped
}

struct OnionPeer {
    pk: [u8; 32],
    addrs: Vec<Multiaddr>,
    sig: Option<Vec<u8>>,
    epoch: u64,
    not_after: u64,
    operator: String,
    sig2: Option<Vec<u8>>,
}

struct LearnedHop {
    pk: [u8; 32],
    sig: Option<Vec<u8>>,
    epoch: u64,
    not_after: u64,
    operator: String,
    sig2: Option<Vec<u8>>,
}

const MAX_PENDING_ONION: usize = 16;
const MAX_ONION_HINTS: usize = 32;

fn addr_is_unspecified(ma: &Multiaddr) -> bool {
    ma.iter().any(|p| match p {
        Protocol::Ip4(v4) => v4.is_unspecified(),
        Protocol::Ip6(v6) => v6.is_unspecified(),
        _ => false,
    })
}

fn addr_is_quic(ma: &Multiaddr) -> bool {
    ma.to_string().contains("quic")
}

/// Publicly routable unicast address (excludes loopback, unspecified, RFC1918 LAN,
/// link-local, CGNAT 100.64.0.0/10, IPv6 ULA/link-local).
fn addr_is_public_routable(ma: &Multiaddr) -> bool {
    if ma.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        return false;
    }
    for p in ma.iter() {
        match p {
            Protocol::Ip4(v4) => {
                let o = v4.octets();
                let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
                let non_public = v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || v4.is_multicast()
                    || cgnat;
                return !non_public;
            }
            Protocol::Ip6(v6) => {
                let s = v6.segments();
                let ula = (s[0] & 0xfe00) == 0xfc00;
                let link_local = (s[0] & 0xffc0) == 0xfe80;
                let non_public = v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || ula
                    || link_local;
                return !non_public;
            }
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => return true,
            _ => {}
        }
    }
    false
}

/// Register our public TCP multiaddr as a swarm external address so libp2p-relay
/// includes it in Hop reservations (otherwise clients get NoAddressesInReservation).
fn sync_external_addrs(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    host: &str,
    libp2p_port: u16,
) {
    let host = host.trim();
    if host.is_empty() || libp2p_port == 0 {
        return;
    }
    let host_part = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        format!("/ip4/{host}")
    } else if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("/ip6/{host}")
    } else {
        format!("/dns4/{host}")
    };
    if let Ok(ma) = format!("{host_part}/tcp/{libp2p_port}").parse::<Multiaddr>() {
        if addr_is_public_routable(&ma) {
            swarm.add_external_address(ma);
        }
    }
}

/// Derive our public TCP external address from a peer's Identify `observed_addr`
/// when behind cloud NAT and `PUBLIC_HOST` is not configured.
fn external_addr_from_observed(observed: &Multiaddr, libp2p_port: u16) -> Option<Multiaddr> {
    if libp2p_port == 0 || !addr_is_public_routable(observed) || addr_is_quic(observed) {
        return None;
    }
    let ip_part = observed.iter().find_map(|p| match p {
        Protocol::Ip4(v4) => Some(format!("/ip4/{v4}")),
        Protocol::Ip6(v6) => Some(format!("/ip6/{v6}")),
        _ => None,
    })?;
    format!("{ip_part}/tcp/{libp2p_port}").parse().ok()
}

fn addr_is_loopback(ma: &Multiaddr) -> bool {
    ma.iter().any(|p| match p {
        Protocol::Ip4(ip) => ip.is_loopback(),
        Protocol::Ip6(ip) => ip.is_loopback(),
        _ => false,
    })
}

fn normalize_onion_peer_addr(mut addr: Multiaddr, peer: PeerId) -> Option<Multiaddr> {
    if addr_is_unspecified(&addr)
        || addr_is_loopback(&addr)
        || addr_is_quic(&addr)
        || addr.to_string().contains("p2p-circuit")
    {
        return None;
    }
    if !addr.iter().any(|p| matches!(p, Protocol::P2p(_))) {
        addr.push(Protocol::P2p(peer));
    }
    Some(addr)
}

/// Derive a peer's public TCP multiaddr from an established TCP or QUIC remote address
/// (useful when the peer sits behind cloud NAT and only reports private `listen_addrs`).
fn public_tcp_from_remote(remote: &Multiaddr, tcp_port: u16) -> Option<Multiaddr> {
    if tcp_port == 0 {
        return None;
    }
    let ip_part = remote.iter().find_map(|p| match p {
        Protocol::Ip4(v4) => Some(format!("/ip4/{v4}")),
        Protocol::Ip6(v6) => Some(format!("/ip6/{v6}")),
        _ => None,
    })?;
    let ma: Multiaddr = format!("{ip_part}/tcp/{tcp_port}").parse().ok()?;
    if addr_is_public_routable(&ma) {
        Some(ma)
    } else {
        None
    }
}

fn remember_onion_peer(
    dir: &mut HashMap<PeerId, OnionPeer>,
    peer: PeerId,
    learned: LearnedHop,
    addrs: impl IntoIterator<Item = Multiaddr>,
) -> bool {
    let mut changed = !dir.contains_key(&peer);
    let slot = dir.entry(peer).or_insert(OnionPeer {
        pk: learned.pk,
        addrs: Vec::new(),
        sig: learned.sig.clone(),
        epoch: 0,
        not_after: 0,
        operator: String::new(),
        sig2: None,
    });
    if learned.epoch > 0 && learned.sig2.is_some() {
        if learned.epoch >= slot.epoch {
            if slot.pk != learned.pk
                || slot.epoch != learned.epoch
                || slot.not_after != learned.not_after
                || slot.operator != learned.operator
                || slot.sig2 != learned.sig2
            {
                changed = true;
            }
            slot.pk = learned.pk;
            slot.epoch = learned.epoch;
            slot.not_after = learned.not_after;
            slot.operator = learned.operator;
            slot.sig2 = learned.sig2;
        }
    } else if slot.epoch == 0 || slot.pk == learned.pk {
        if slot.pk != learned.pk {
            changed = true;
        }
        slot.pk = learned.pk;
    }
    if learned.sig.is_some() && slot.sig != learned.sig {
        slot.sig = learned.sig;
        changed = true;
    }
    let normalized: Vec<Multiaddr> = addrs
        .into_iter()
        .filter_map(|a| normalize_onion_peer_addr(a, peer))
        .collect();
    let has_public = normalized.iter().any(addr_is_public_routable)
        || slot.addrs.iter().any(addr_is_public_routable);
    if has_public {
        let before = slot.addrs.len();
        slot.addrs.retain(addr_is_public_routable);
        if slot.addrs.len() != before {
            changed = true;
        }
    }
    for addr in normalized {
        if has_public && !addr_is_public_routable(&addr) {
            continue;
        }
        if !slot.addrs.contains(&addr) {
            slot.addrs.push(addr);
            changed = true;
        }
    }
    changed
}

fn advertised_self_addrs(
    listen: &[Multiaddr],
    public_host: &str,
    libp2p_port: u16,
    local: PeerId,
) -> Vec<Multiaddr> {
    let mut out = Vec::new();
    if !public_host.is_empty() {
        let host_part = if public_host.parse::<std::net::Ipv4Addr>().is_ok() {
            format!("/ip4/{public_host}")
        } else if public_host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("/ip6/{public_host}")
        } else {
            format!("/dns4/{public_host}")
        };
        if let Ok(mut ma) = format!("{host_part}/tcp/{libp2p_port}").parse::<Multiaddr>() {
            ma.push(Protocol::P2p(local));
            out.push(ma);
        }
    }
    for addr in listen {
        if addr_is_unspecified(addr) || addr_is_quic(addr) || addr.to_string().contains("p2p-circuit")
        {
            continue;
        }
        let mut a = addr.clone();
        if !a.iter().any(|p| matches!(p, Protocol::P2p(_))) {
            a.push(Protocol::P2p(local));
        }
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

fn circuit_dial_addrs(relay_tcp: &[Multiaddr], dest: PeerId) -> Vec<Multiaddr> {
    let mut out = Vec::new();
    for addr in relay_tcp {
        if addr.to_string().contains("p2p-circuit") {
            continue;
        }
        let mut a = addr.clone();
        a.push(Protocol::P2pCircuit);
        a.push(Protocol::P2p(dest));
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

fn onion_directory_packet(
    local: PeerId,
    local_pk: [u8; 32],
    local_sig: &[u8],
    local_epoch: u64,
    local_until: u64,
    local_op: &str,
    local_sig2: &[u8],
    self_addrs: &[Multiaddr],
    dir: &HashMap<PeerId, OnionPeer>,
) -> V1Packet {
    let mut hints = Vec::new();
    hints.push(OnionHopHint {
        peer_id: local.to_string(),
        pk_hex: crate::onion::hex32(&local_pk),
        addrs: self_addrs.iter().map(|a| a.to_string()).collect(),
        sig_hex: crate::onion::hex_bytes(local_sig),
        epoch: local_epoch,
        not_after: local_until,
        operator: local_op.to_string(),
        sig2_hex: crate::onion::hex_bytes(local_sig2),
    });
    for (pid, peer) in dir {
        if *pid == local || hints.len() >= MAX_ONION_HINTS {
            continue;
        }
        let Some(sig) = peer.sig.as_ref() else {
            continue;
        };
        let peer_addrs: Vec<String> = peer
            .addrs
            .iter()
            .filter_map(|a| normalize_onion_peer_addr(a.clone(), *pid))
            .map(|a| a.to_string())
            .collect();
        hints.push(OnionHopHint {
            peer_id: pid.to_string(),
            pk_hex: crate::onion::hex32(&peer.pk),
            addrs: peer_addrs,
            sig_hex: crate::onion::hex_bytes(sig),
            epoch: peer.epoch,
            not_after: peer.not_after,
            operator: peer.operator.clone(),
            sig2_hex: peer
                .sig2
                .as_ref()
                .map(|s| crate::onion::hex_bytes(s))
                .unwrap_or_default(),
        });
    }
    let addrs: Vec<String> = hints.iter().flat_map(|h| h.addrs.iter().cloned()).collect();
    V1Packet::BootstrapGossip {
        addrs,
        onion_keys: hints,
    }
}

fn enqueue_onion(
    pending: &mut HashMap<PeerId, Vec<V1Packet>>,
    next: PeerId,
    packet: V1Packet,
) {
    let q = pending.entry(next).or_default();
    if q.len() >= MAX_PENDING_ONION {
        q.remove(0);
    }
    q.push(packet);
}

/// Частота forward: предыдущий hop и общий потолок. 120/мин мало —
/// средний hop суммирует много клиентов.
const FORWARD_PER_PREV: u32 = 600;
const FORWARD_GLOBAL: u32 = 6000;

struct ForwardRateLimit {
    by_prev: HashMap<PeerId, (std::time::Instant, u32)>,
    global: (std::time::Instant, u32),
}

impl ForwardRateLimit {
    fn allow(&mut self, prev: PeerId) -> bool {
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(60);
        let e = self.by_prev.entry(prev).or_insert((now, 0));
        if now.duration_since(e.0) >= window {
            *e = (now, 0);
        }
        if now.duration_since(self.global.0) >= window {
            self.global = (now, 0);
        }
        if e.1 >= FORWARD_PER_PREV || self.global.1 >= FORWARD_GLOBAL {
            return false;
        }
        e.1 += 1;
        self.global.1 += 1;
        true
    }
}

fn wire_out(peer: &PeerId, packet: V1Packet, cbor_peers: &HashSet<PeerId>) -> rr_codec::WireMsg {
    rr_codec::WireMsg {
        cbor: cbor_peers.contains(peer),
        packet,
    }
}

fn rr_send(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    peer: &PeerId,
    packet: V1Packet,
    cbor_peers: &HashSet<PeerId>,
) -> libp2p::request_response::OutboundRequestId {
    swarm
        .behaviour_mut()
        .request_response
        .send_request(peer, wire_out(peer, packet, cbor_peers))
}

/// Owner signature stays here. `take_batch` only pops the queue id.
fn queue_query_ok(
    mail: &mut RelayMailbox,
    queue_id: &[u8; 32],
    ts: u64,
    nonce: &[u8; 32],
    sig: &[u8],
    now: u64,
) -> bool {
    if sig.is_empty() || ts.abs_diff(now) > 120 {
        return false;
    }
    let Some(owner_pk) = mail.owner_pk(queue_id, now).map(|pk| pk.to_vec()) else {
        return false;
    };
    if !mail.take_challenge(queue_id, nonce, now) {
        return false;
    }
    let Ok(pk) = identity::PublicKey::try_decode_protobuf(&owner_pk) else {
        return false;
    };
    pk.verify(&queue_mail::query_message(queue_id, ts, nonce), sig)
}

/// `false` — канал ответа уже закрыт и ответ не ушёл. Ящик и очередь
/// возвращают снятую пачку через [`undo_box`].
fn send_rr_response(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    channel: libp2p::request_response::ResponseChannel<rr_codec::WireMsg>,
    cbor: bool,
    packet: V1Packet,
) -> bool {
    swarm
        .behaviour_mut()
        .request_response
        .send_response(channel, rr_codec::WireMsg { packet, cbor })
        .is_ok()
}

struct BoxEffect {
    response: V1Packet,
    restore_queue: Option<([u8; 32], Vec<Vec<u8>>)>,
    restore_legacy: Option<(String, Vec<OfflineEnvelope>)>,
}

impl BoxEffect {
    fn bare(response: V1Packet) -> Self {
        Self {
            response,
            restore_queue: None,
            restore_legacy: None,
        }
    }
}

fn undo_box(mail: &mut RelayMailbox, effect: BoxEffect) {
    let now = crate::relay_mailbox::now_secs();
    let mut changed = false;
    if let Some((id, blobs)) = effect.restore_queue {
        mail.restore_queue(&id, blobs, now);
        changed = true;
    }
    if let Some((recipient, envs)) = effect.restore_legacy {
        mail.restore_legacy(&recipient, envs, now);
        changed = true;
    }
    if changed {
        mail.mark_dirty();
    }
}

/// Один `info` на очередь за две секунды. Пачка кусков не заливает журнал.
fn log_queue_store(queue_id: &[u8; 32], bucket: u32) {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static LAST: Mutex<Option<([u8; 8], Instant)>> = Mutex::new(None);
    let mut key = [0u8; 8];
    key.copy_from_slice(&queue_id[..8]);
    let now = Instant::now();
    let mut slot = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((prev, at)) = *slot {
        if prev == key && now.saturating_duration_since(at) < Duration::from_secs(2) {
            tracing::debug!("{}", queue_mail::queue_store_log(queue_id, bucket));
            return;
        }
    }
    *slot = Some((key, now));
    tracing::info!("{}", queue_mail::queue_store_log(queue_id, bucket));
}

/// Same mailbox and queue operations as a direct `/void/chat` request.
/// `authed` is the Noise peer. The onion exit passes `None`: a previous hop
/// is not the owner, and its PeerId is not charged for the box.
fn box_response(
    packet: V1Packet,
    authed: Option<PeerId>,
    mail: &mut RelayMailbox,
) -> Option<BoxEffect> {
    let now = crate::relay_mailbox::now_secs();
    let batch = crate::relay_mailbox::DELIVER_BATCH_PLAIN_BYTES;
    match packet {
        V1Packet::OfflineMailboxStore {
            recipient,
            envelopes,
        } => {
            if mail.accept_legacy(&recipient, envelopes, now) {
                mail.mark_dirty();
                Some(BoxEffect::bare(V1Packet::Ack))
            } else {
                Some(BoxEffect::bare(V1Packet::OfflineMailboxDeliver {
                    envelopes: Vec::new(),
                }))
            }
        }
        V1Packet::MailboxChallengeRequest { recipient } => {
            let response = match recipient.parse::<PeerId>() {
                Ok(pid) => {
                    let (nonce, ts) = mail.issue_legacy_challenge(pid, now);
                    V1Packet::MailboxChallenge { nonce, ts }
                }
                Err(_) => V1Packet::Ack,
            };
            Some(BoxEffect::bare(response))
        }
        V1Packet::OfflineMailboxQuery {
            recipient,
            ts,
            nonce,
            sig,
        } => {
            let Ok(recip_peer) = recipient.parse::<PeerId>() else {
                return Some(BoxEffect::bare(V1Packet::Ack));
            };
            let own = match authed {
                Some(id) if id == recip_peer => true,
                _ => mail.authorize_legacy_query(&recip_peer, ts, &nonce, &sig, now),
            };
            if !own {
                tracing::debug!(
                    via_onion = authed.is_none(),
                    "relay: mailbox query for foreign or unsigned recipient denied"
                );
                return Some(BoxEffect::bare(V1Packet::Ack));
            }
            let envs = if authed.is_none() {
                mail.take_legacy_for_onion(
                    &recipient,
                    crate::relay_mailbox::ONION_DELIVER_MAX_JSON_BYTES,
                    now,
                )
            } else {
                mail.take_legacy(&recipient, batch, now)
            };
            if envs.is_empty() {
                return Some(BoxEffect::bare(V1Packet::Ack));
            }
            mail.mark_dirty();
            tracing::debug!(
                count = envs.len(),
                via_onion = authed.is_none(),
                "relay: delivering legacy mail batch"
            );
            Some(BoxEffect {
                response: V1Packet::OfflineMailboxDeliver {
                    envelopes: envs.clone(),
                },
                restore_queue: None,
                restore_legacy: Some((recipient, envs)),
            })
        }
        V1Packet::CreateQueue {
            queue_id,
            owner_pk,
            write_token,
            expiry,
            sig,
        } => {
            let ok = mail.create(queue_id, owner_pk, write_token, expiry, &sig, now);
            if ok {
                mail.mark_dirty();
            } else {
                tracing::debug!("relay: queue create rejected");
            }
            let response = if ok {
                V1Packet::Ack
            } else {
                V1Packet::QueueDeliver { blobs: Vec::new() }
            };
            Some(BoxEffect::bare(response))
        }
        V1Packet::QueueStore {
            queue_id,
            proof,
            blob,
        } => {
            let accepted = match mail.store(&queue_id, &proof, blob, now) {
                crate::relay_mailbox::StoreResult::Stored { bucket } => {
                    mail.mark_dirty();
                    log_queue_store(&queue_id, bucket);
                    true
                }
                crate::relay_mailbox::StoreResult::Duplicate { .. } => true,
                crate::relay_mailbox::StoreResult::Rejected => {
                    tracing::debug!("relay: queue store rejected");
                    false
                }
            };
            let response = if accepted {
                V1Packet::Ack
            } else {
                V1Packet::QueueDeliver { blobs: Vec::new() }
            };
            Some(BoxEffect::bare(response))
        }
        V1Packet::QueueChallengeRequest { queue_id } => {
            let response = match mail.issue_challenge(&queue_id, now) {
                Some((nonce, ts)) => V1Packet::QueueChallenge { nonce, ts },
                None => V1Packet::Ack,
            };
            Some(BoxEffect::bare(response))
        }
        V1Packet::QueueQuery {
            queue_id,
            ts,
            nonce,
            sig,
        } => {
            let blobs = if queue_query_ok(mail, &queue_id, ts, &nonce, &sig, now) {
                mail.take_batch(&queue_id, batch, now)
            } else {
                Vec::new()
            };
            if blobs.is_empty() {
                return Some(BoxEffect::bare(V1Packet::Ack));
            }
            mail.mark_dirty();
            Some(BoxEffect {
                response: V1Packet::QueueDeliver {
                    blobs: blobs.clone(),
                },
                restore_queue: Some((queue_id, blobs)),
                restore_legacy: None,
            })
        }
        _ => None,
    }
}

/// Exit: open the deliver seal, run the box frame, wrap the reply on `reply_hops`.
fn mailbox_exit_cell(
    body: &[u8],
    keypair: &identity::Keypair,
    local: PeerId,
    mail: &mut RelayMailbox,
) -> Option<(PeerId, V1Packet)> {
    let sealed = void_onion::deliver_bytes(body)?;
    let sk = void_envelope::offline_mail::identity_offline_secret(keypair)?;
    let plain = void_onion::open_deliver(&sk, sealed).ok()?;
    let (packet, route) = decode_v2_mailbox(&plain)?;
    let effect = box_response(packet, None, mail)?;
    let dest = match route.reply_to {
        Some(dest) if !route.reply_hops.is_empty() => dest,
        _ => {
            undo_box(mail, effect);
            return None;
        }
    };
    let next = route.reply_hops[0].0;
    if next == local {
        undo_box(mail, effect);
        return None;
    }
    match wrap_mailbox_reply(&route.reply_hops, dest, &effect.response, route.token) {
        Some(cell) => Some((next, cell)),
        None => {
            undo_box(mail, effect);
            tracing::debug!("onion: mailbox reply does not fit");
            None
        }
    }
}

fn onion_try_forward(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    next: PeerId,
    packet: V1Packet,
    onion_dir: &HashMap<PeerId, OnionPeer>,
    _self_addrs: &[Multiaddr],
    pending: &mut HashMap<PeerId, Vec<V1Packet>>,
    identified: &std::collections::HashSet<PeerId>,
    identify_sent: &std::collections::HashSet<PeerId>,
    from: PeerId,
    rate: &mut ForwardRateLimit,
    cbor_peers: &HashSet<PeerId>,
    count_rate: bool,
) {
    if next == *swarm.local_peer_id() {
        tracing::debug!("onion: skip forward to self");
        return;
    }
    if swarm.is_connected(&next)
        && identified.contains(&next)
        && identify_sent.contains(&next)
    {
        if count_rate && !rate.allow(from) {
            tracing::debug!("onion: forward rate");
            return;
        }
        let _ = rr_send(swarm, &next, packet, cbor_peers);
        return;
    }
    let mut addrs = Vec::new();
    if let Some(peer) = onion_dir.get(&next) {
        addrs.extend(peer.addrs.iter().cloned());
        for addr in &peer.addrs {
            swarm.behaviour_mut().kad.add_address(&next, addr.clone());
        }
    }
    for (relay_id, relay) in onion_dir {
        if *relay_id == next || *relay_id == *swarm.local_peer_id() {
            continue;
        }
        addrs.extend(circuit_dial_addrs(&relay.addrs, next));
    }
    addrs.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
    addrs.dedup();
    if !addrs.is_empty() {
        dial_peer_best_effort(swarm, next, addrs);
    }
    enqueue_onion(pending, next, packet);
}

enum RrClass {
    Mail,
    Onion,
    /// Живой чат. `Ack` выглядел бы как доставка.
    Live,
    /// Hello уже учтён (бит CBOR). Сессию нода не открывает и `Ack` не шлёт.
    Noted,
    /// Кадр крейта, который эта нода не обслуживает.
    Unsupported,
}

fn rr_class(packet: &V1Packet) -> RrClass {
    match packet {
        V1Packet::OfflineMailboxStore { .. }
        | V1Packet::OfflineMailboxQuery { .. }
        | V1Packet::MailboxChallengeRequest { .. }
        | V1Packet::CreateQueue { .. }
        | V1Packet::QueueStore { .. }
        | V1Packet::QueueChallengeRequest { .. }
        | V1Packet::QueueQuery { .. }
        | V1Packet::PrekeyPut { .. }
        | V1Packet::PrekeyGet { .. } => RrClass::Mail,
        V1Packet::Onion { .. }
        | V1Packet::Onion2 { .. }
        | V1Packet::OnionDrop { .. }
        | V1Packet::BootstrapGossip { .. } => RrClass::Onion,
        V1Packet::Encrypted { .. } => RrClass::Live,
        V1Packet::Hello { .. } => RrClass::Noted,
        _ => RrClass::Unsupported,
    }
}

/// Ящик, очередь и prekey. Канал, TCP-`PeerId` и кадр приходят из `main`.
fn dispatch_mail(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    channel: libp2p::request_response::ResponseChannel<rr_codec::WireMsg>,
    peer: PeerId,
    packet: V1Packet,
    cbor: bool,
    mail: &mut RelayMailbox,
    prekeys: &mut PrekeyDir,
) {
    match packet {
        V1Packet::OfflineMailboxStore { .. }
        | V1Packet::OfflineMailboxQuery { .. }
        | V1Packet::MailboxChallengeRequest { .. }
        | V1Packet::CreateQueue { .. }
        | V1Packet::QueueStore { .. }
        | V1Packet::QueueChallengeRequest { .. }
        | V1Packet::QueueQuery { .. } => {
            let Some(effect) = box_response(packet, Some(peer), mail) else {
                drop(channel);
                tracing::debug!("relay: mail frame produced no response");
                return;
            };
            let BoxEffect {
                response,
                restore_queue,
                restore_legacy,
            } = effect;
            if !send_rr_response(swarm, channel, cbor, response) {
                // Пачка уже снята с ящика/очереди. Без ответа клиент её не
                // получит и на следующий запрос увидит `Ack` — вернуть.
                tracing::debug!("relay: response channel closed, mail batch restored");
                undo_box(
                    mail,
                    BoxEffect {
                        response: V1Packet::Ack,
                        restore_queue,
                        restore_legacy,
                    },
                );
            }
        }
        V1Packet::PrekeyPut {
            peer_id,
            public_key,
            not_after,
            sig,
            opks,
            kem_ek,
        } => {
            let owner_ok = peer_id.parse::<PeerId>().ok() == Some(peer);
            let now = void_envelope::offline_mail::prekey_unix_now();
            let stored = owner_ok
                && prekeys.put(
                    &peer_id,
                    public_key,
                    not_after,
                    sig,
                    &kem_ek,
                    opks,
                    now,
                );
            let response = if stored {
                tracing::debug!("relay: prekey stored");
                V1Packet::Ack
            } else {
                tracing::warn!(owner_ok, "relay: prekey put rejected");
                V1Packet::QueueDeliver { blobs: Vec::new() }
            };
            send_rr_response(swarm, channel, cbor, response);
        }
        V1Packet::PrekeyGet { peer_id } => {
            let now = void_envelope::offline_mail::prekey_unix_now();
            let is_self = peer_id.parse::<PeerId>().ok() == Some(peer);
            let offer = if is_self {
                prekeys.peek(&peer_id, now)
            } else {
                prekeys.take(&peer_id, now)
            };
            let response = if let Some(parts) = offer {
                tracing::debug!(is_self, "relay: prekey hit");
                V1Packet::PrekeyOffer {
                    peer_id,
                    public_key: parts.public_key,
                    not_after: parts.not_after,
                    sig: parts.sig,
                    opk: parts.opk,
                    kem_ek: parts.kem_ek,
                }
            } else {
                tracing::debug!(is_self, "relay: prekey miss");
                V1Packet::Ack
            };
            send_rr_response(swarm, channel, cbor, response);
        }
        _ => {
            drop(channel);
            tracing::debug!("relay: unsupported frame, request closed");
        }
    }
}

/// Обе луковицы, выход ящика и gossip. Входной запрос ячейки — короткий `Ack`.
async fn dispatch_onion(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    channel: libp2p::request_response::ResponseChannel<rr_codec::WireMsg>,
    peer: PeerId,
    packet: V1Packet,
    cbor: bool,
    app: &AppState,
    local_peer_id: PeerId,
    listen_addrs: &[Multiaddr],
    onion_mat: &mut crate::onion::OnionMaterial,
    onion_eph_seen: &mut crate::onion::EphReplay,
    onion_v2_seen: &mut void_onion::OnionReplay,
    onion_dir: &mut HashMap<PeerId, OnionPeer>,
    pending_onion: &mut HashMap<PeerId, Vec<V1Packet>>,
    identified: &HashSet<PeerId>,
    identify_sent: &HashSet<PeerId>,
    forward_rate: &mut ForwardRateLimit,
    cbor_peers: &HashSet<PeerId>,
    relay_mail: &mut RelayMailbox,
) {
    match packet {
        V1Packet::Onion { eph, nonce, ct } => {
            match crate::onion::open_material(onion_mat, &eph, &nonce, &ct) {
                Ok(_payload) if !onion_eph_seen.note(&eph) => {
                    tracing::debug!("onion: replayed cell dropped");
                }
                Ok(payload) => match payload.next.parse::<PeerId>() {
                    Ok(next) => {
                        match serde_json::from_value::<V1Packet>(payload.inner) {
                            Ok(inner) => {
                                let reach = app.reach.read().await;
                                let self_addrs = advertised_self_addrs(
                                    listen_addrs,
                                    &reach.host,
                                    reach.libp2p_port,
                                    local_peer_id,
                                );
                                if next == local_peer_id {
                                    match inner {
                                        V1Packet::OnionDrop { .. } => {
                                            tracing::debug!(
                                                "onion: OnionDrop on exit (ignored)"
                                            );
                                        }
                                        other => {
                                            if let Some(effect) =
                                                box_response(other, None, relay_mail)
                                            {
                                                // v1 cell has no return path in the seal.
                                                undo_box(relay_mail, effect);
                                            }
                                        }
                                    }
                                } else {
                                    let live = swarm.is_connected(&next);
                                    tracing::debug!(connected = live, "onion: forward");
                                    onion_try_forward(
                                        swarm,
                                        next,
                                        inner,
                                        onion_dir,
                                        &self_addrs,
                                        pending_onion,
                                        identified,
                                        identify_sent,
                                        peer,
                                        forward_rate,
                                        cbor_peers,
                                        true,
                                    );
                                }
                            }
                            Err(e) => tracing::warn!("onion: inner decode: {e}"),
                        }
                    }
                    Err(_) => tracing::warn!("onion: bad next hop id"),
                },
                Err(e) => tracing::debug!("onion: open failed: {e}"),
            }
            send_rr_response(swarm, channel, cbor, V1Packet::Ack);
        }
        V1Packet::Onion2 { cell_b64 } => {
            let cell = crate::onion::b64_decode(&cell_b64);
            if let Some(cell) = cell {
                let now = std::time::Instant::now();
                if onion_v2_seen.is_replay(&cell, now) {
                    tracing::debug!("onion: replayed cell dropped");
                } else {
                    match crate::onion::peel_material(onion_mat, &cell) {
                        Ok(peeled) => {
                            onion_v2_seen.note(&cell, now);
                            match peeled {
                                crate::onion::V2Peel::Forward { next, cell } => {
                                    let live = swarm.is_connected(&next);
                                    tracing::debug!(connected = live, "onion: forward");
                                    let reach = app.reach.read().await;
                                    let self_addrs = advertised_self_addrs(
                                        listen_addrs,
                                        &reach.host,
                                        reach.libp2p_port,
                                        local_peer_id,
                                    );
                                    onion_try_forward(
                                        swarm,
                                        next,
                                        V1Packet::Onion2 {
                                            cell_b64: crate::onion::b64_encode(&cell),
                                        },
                                        onion_dir,
                                        &self_addrs,
                                        pending_onion,
                                        identified,
                                        identify_sent,
                                        peer,
                                        forward_rate,
                                        cbor_peers,
                                        true,
                                    );
                                }
                                crate::onion::V2Peel::Deliver { next, body } => {
                                    let reach = app.reach.read().await;
                                    let self_addrs = advertised_self_addrs(
                                        listen_addrs,
                                        &reach.host,
                                        reach.libp2p_port,
                                        local_peer_id,
                                    );
                                    if next == local_peer_id {
                                        if let Some((hop, cell)) = mailbox_exit_cell(
                                            &body,
                                            &app.keypair,
                                            local_peer_id,
                                            relay_mail,
                                        ) {
                                            onion_try_forward(
                                                swarm,
                                                hop,
                                                cell,
                                                onion_dir,
                                                &self_addrs,
                                                pending_onion,
                                                identified,
                                                identify_sent,
                                                peer,
                                                forward_rate,
                                                cbor_peers,
                                                false,
                                            );
                                        }
                                    } else {
                                        let live = swarm.is_connected(&next);
                                        tracing::debug!(connected = live, "onion: forward");
                                        onion_try_forward(
                                            swarm,
                                            next,
                                            V1Packet::OnionDeliver {
                                                body_b64: crate::onion::b64_encode(&body),
                                            },
                                            onion_dir,
                                            &self_addrs,
                                            pending_onion,
                                            identified,
                                            identify_sent,
                                            peer,
                                            forward_rate,
                                            cbor_peers,
                                            true,
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => tracing::debug!("onion: open failed: {e}"),
                    }
                }
            }
            send_rr_response(swarm, channel, cbor, V1Packet::Ack);
        }
        V1Packet::OnionDrop { .. } => {
            tracing::debug!("onion: OnionDrop on node (ignored)");
            send_rr_response(swarm, channel, cbor, V1Packet::Ack);
        }
        V1Packet::BootstrapGossip {
            onion_keys: hints, ..
        } => {
            for hint in hints {
                let Ok(pid) = hint.peer_id.parse::<PeerId>() else {
                    continue;
                };
                if pid == local_peer_id {
                    continue;
                }
                let Some(pk) = crate::onion::parse_hex32(&hint.pk_hex) else {
                    continue;
                };
                let Some(sig) = crate::onion::parse_hex_bytes(&hint.sig_hex) else {
                    continue;
                };
                if !crate::onion::verify_onion_pk_sig(pid, &pk, &sig) {
                    continue;
                }
                let addrs = hint.addrs.iter().filter_map(|s| s.parse::<Multiaddr>().ok());
                let now = crate::onion::unix_now();
                let sig2 = crate::onion::parse_hex_bytes(&hint.sig2_hex).filter(|s| {
                    crate::onion::desc_fresh(hint.epoch, hint.not_after, now)
                        && crate::onion::verify_onion_desc(
                            pid,
                            &pk,
                            hint.epoch,
                            hint.not_after,
                            &hint.operator,
                            s,
                        )
                });
                let learned_epoch = if sig2.is_some() { hint.epoch } else { 0 };
                remember_onion_peer(
                    onion_dir,
                    pid,
                    LearnedHop {
                        pk,
                        sig: Some(sig),
                        epoch: learned_epoch,
                        not_after: hint.not_after,
                        operator: hint.operator.clone(),
                        sig2,
                    },
                    addrs,
                );
            }
            send_rr_response(swarm, channel, cbor, V1Packet::Ack);
        }
        _ => {
            drop(channel);
            tracing::debug!("relay: unsupported frame, request closed");
        }
    }
}

fn flush_pending_onion(
    swarm: &mut libp2p::Swarm<BootBehaviour>,
    pending: &mut HashMap<PeerId, Vec<V1Packet>>,
    peer: PeerId,
    cbor_peers: &HashSet<PeerId>,
) {
    let Some(pkts) = pending.remove(&peer) else {
        return;
    };
    for pkt in pkts {
        let _ = rr_send(swarm, &peer, pkt, cbor_peers);
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    enable_utf8_stdio();
    let lang = prompt_language().await;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let keypair = load_or_create_keypair(Path::new(IDENTITY_FILE))?;
    let local_peer_id = keypair.public().to_peer_id();
    let mut onion_mat =
        crate::onion::OnionMaterial::load(Path::new(crate::onion::ONION_KEY_FILE))?;
    let mut onion_pk = onion_mat.pk();
    let mut local_onion_sig =
        crate::onion::sign_onion_pk(&keypair, local_peer_id, &onion_pk).unwrap_or_default();
    let mut local_sig2 = keypair
        .sign(&crate::onion::desc_message(
            local_peer_id,
            &onion_pk,
            onion_mat.epoch,
            onion_mat.not_after,
            &onion_mat.operator,
        ))
        .unwrap_or_default();
    let identify_agent = crate::onion::agent_version_v2(
        IDENTIFY_AGENT_VERSION,
        &onion_pk,
        local_peer_id,
        &keypair,
        onion_mat.epoch,
        onion_mat.not_after,
        &onion_mat.operator,
    );

    let libp2p_port: u16 = std::env::var("LISTEN_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4001);
    let seed_port: u16 = std::env::var("SEED_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4010);
    let seed_bind: String =
        std::env::var("SEED_BIND").unwrap_or_else(|_| format!("0.0.0.0:{seed_port}"));

    let reach = port_pub::discover(libp2p_port, seed_port).await;
    let store = NodesStore::load(NODES_FILE, &keypair).await?;
    let mailbox_key = crate::seal::seal_key(&keypair, b"VOID_MAILBOX_v1")?;
    let prekey_key = crate::seal::seal_key(&keypair, b"VOID_PREKEY_v1")?;
    let app_state = Arc::new(AppState {
        keypair: keypair.clone(),
        my_peer_id_b58: local_peer_id.to_base58(),
        store,
        reach: tokio::sync::RwLock::new(reach),
    });

    println!();
    println!("{}", lang.banner_title());
    println!("{} {}", lang.peer_id(), local_peer_id);
    println!("{}{} (env LISTEN_PORT)", lang.libp2p_port(), libp2p_port);
    println!("{}{} (env SEED_PORT)", lang.seed_port(), seed_port);
    {
        let r = app_state.reach.read().await;
        if !r.host.is_empty() {
            println!("{}{} (public)", lang.public_host(), r.host);
        }
        if r.libp2p_port != libp2p_port || r.seed_port != seed_port {
            println!(
                ">>> public ports: libp2p {} seed {} ({})",
                r.libp2p_port, r.seed_port, r.source
            );
        }
    }
    println!(
        "{}",
        lang.known_nodes(app_state.store.len().await, NODES_FILE)
    );
    println!("{}{}", lang.onion_pk(), crate::onion::hex32(&onion_pk));
    println!();

    // ---------- ask the operator for an entry-point ----------
    let answer = resolve_join_seed(lang, seed_port).await;

    // ---------- libp2p swarm ----------
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            || {
                let mut c = yamux::Config::default();
                c.set_max_num_streams(512);
                c
            },
        )?
        .with_quic()
        .with_dns()?
        .with_relay_client(noise::Config::new, || {
            let mut c = yamux::Config::default();
            c.set_max_num_streams(512);
            c
        })?
        .with_behaviour(|key, relay_client| {
            let pid = key.public().to_peer_id();

            let identify = identify::Behaviour::new(
                identify::Config::new(IDENTIFY_PROTOCOL_VERSION.into(), key.public())
                    .with_agent_version(identify_agent.clone())
                    .with_push_listen_addr_updates(true),
            );

            let store = kad_store::VoidKadStore::new(pid);
            let mut cfg = kad::Config::new(StreamProtocol::new("/void/kad/1.0.0"));
            cfg.set_periodic_bootstrap_interval(Some(Duration::from_secs(5 * 60)));
            cfg.set_query_timeout(Duration::from_secs(15));
            let mut kad = kad::Behaviour::with_config(pid, store, cfg);
            kad.set_mode(Some(kad::Mode::Server));

            // Private VOID relay: default libp2p limits (16 circuits, 128 KiB,
            // 2 min, 1 reservation/circuit per IP per minute) drop same-NAT
            // clients and kill chat. Both peers often share one public IP.
            let mut relay_cfg = relay::Config::default();
            relay_cfg.max_reservations = 1024;
            relay_cfg.max_reservations_per_peer = 32;
            relay_cfg.max_circuits = 256;
            relay_cfg.max_circuits_per_peer = 32;
            relay_cfg.max_circuit_duration = Duration::from_secs(60 * 60);
            relay_cfg.max_circuit_bytes = 64 * 1024 * 1024;
            relay_cfg.reservation_rate_limiters.clear();
            relay_cfg.circuit_src_rate_limiters.clear();
            let relay = relay::Behaviour::new(pid, relay_cfg);
            let autonat = autonat::Behaviour::new(pid, autonat::Config::default());

            // Ping: интервал 20 с, таймаут 40 с.
            // Default (interval=15, timeout=20) слишком агрессивен для
            // нагруженных сетей — увеличиваем таймаут до 40 с, чтобы
            // кратковременные потери пакетов не разрывали соединения с клиентами.
            let ping = ping::Behaviour::new(
                ping::Config::new()
                    .with_interval(Duration::from_secs(20))
                    .with_timeout(Duration::from_secs(40)),
            );

            let rr_config = libp2p::request_response::Config::default()
                .with_request_timeout(Duration::from_secs(90))
                .with_max_concurrent_streams(256);
            let rr_codec = rr_codec::ChatCodec::new();
            let request_response = libp2p::request_response::Behaviour::with_codec(
                rr_codec,
                [(
                    StreamProtocol::new(CHAT_PROTOCOL),
                    libp2p::request_response::ProtocolSupport::Full,
                )],
                rr_config,
            );

            BootBehaviour {
                identify,
                kad,
                relay,
                relay_client,
                autonat,
                ping,
                request_response,
            }
        })?
        // 20 мин idle-timeout: ping (каждые 20 с) поддерживает соединение,
        // но если клиент пропал совсем — освобождаем ресурсы через 20 мин.
        // 300 с было слишком мало при кратковременных сетевых паузах.
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(1200)))
        .build();

    let tcp_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{libp2p_port}").parse()?;
    swarm.listen_on(tcp_addr)?;
    let quic_addr: Multiaddr = format!("/ip4/0.0.0.0/udp/{libp2p_port}/quic-v1").parse()?;
    if let Err(e) = swarm.listen_on(quic_addr) {
        tracing::warn!("QUIC failed on {}: {:?}", libp2p_port, e);
    }
    {
        let r = app_state.reach.read().await;
        sync_external_addrs(&mut swarm, &r.host, r.libp2p_port);
    }

    // ---------- seed exchange (encrypted) ----------
    if answer.is_empty() {
        let (a, b) = lang.isolated_mode(seed_port);
        println!("{a}");
        println!("{b}");
    } else {
        let (host, port) = split_host_port(&answer, seed_port);
        println!("{}", lang.connecting(&host, port));
        match seed_client::contact(app_state.clone(), &host, port).await {
            Ok(rep) => {
                println!("{}", lang.join_ok());
                println!("{} {}", lang.join_peer_id(), rep.peer_id_b58);
                println!("{} {}", lang.join_agent(), rep.agent);
                println!("{}", lang.join_sent(rep.sent));
                println!("{}", lang.join_received(rep.received));
                println!("{}", lang.join_added(rep.added));

                // Seed Kademlia with received peers and dial them.
                let mut dialed = 0usize;
                let grouped = group_seed_entries(&rep.peers);
                for (pid, addrs) in grouped {
                    if pid == local_peer_id {
                        continue;
                    }
                    for addr in &addrs {
                        swarm.behaviour_mut().kad.add_address(&pid, addr.clone());
                    }
                    dial_peer_best_effort(&mut swarm, pid, addrs);
                    dialed += 1;
                }
                if dialed > 0 {
                    println!("{}", lang.starter_dial(dialed));
                    let _ = swarm.behaviour_mut().kad.bootstrap();
                }
            }
            Err(e) => {
                eprintln!("{}", lang.join_err(&format!("{e:#}")));
                eprintln!("{}", lang.join_err_fallback());
            }
        }
    }

    // Even in standalone mode we dial peers we already knew from previous runs.
    {
        let known = app_state.store.all().await;
        let grouped = group_seed_entries(&known);
        let mut dialed = 0usize;
        for (pid, addrs) in grouped {
            if pid == local_peer_id {
                continue;
            }
            for addr in &addrs {
                swarm.behaviour_mut().kad.add_address(&pid, addr.clone());
            }
            dial_peer_best_effort(&mut swarm, pid, addrs);
            dialed += 1;
        }
        if dialed > 0 {
            tracing::info!(dialed, "dialed cached peers from {NODES_FILE}");
            let _ = swarm.behaviour_mut().kad.bootstrap();
        }
    }

    // ---------- spawn the seed listener ----------
    let seed_state = app_state.clone();
    let seed_task = tokio::spawn(async move {
        if let Err(e) = seed_server::run(seed_state, seed_bind).await {
            tracing::error!(?e, "seed server exited");
        }
    });

    println!();
    println!("{}", lang.multiaddr_header());
    {
        let r = app_state.reach.read().await;
        if !r.host.is_empty() {
            let host_part = if r.host.parse::<std::net::Ipv4Addr>().is_ok() {
                format!("/ip4/{}", r.host)
            } else if r.host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("/ip6/{}", r.host)
            } else {
                format!("/dns4/{}", r.host)
            };
            println!(
                "  {}/tcp/{}/p2p/{}",
                host_part, r.libp2p_port, local_peer_id
            );
        } else {
            println!("  /ip4/<PUBLIC_IP>/tcp/{}/p2p/{}", libp2p_port, local_peer_id);
            println!(
                "  /ip4/<PUBLIC_IP>/udp/{}/quic-v1/p2p/{}",
                libp2p_port, local_peer_id
            );
        }
    }
    println!();
    println!("{}", lang.share_seed());
    {
        let r = app_state.reach.read().await;
        let host = if r.host.is_empty() {
            lang.public_ip_placeholder().to_string()
        } else {
            r.host.clone()
        };
        println!("  {}:{}", host, r.seed_port);
    }
    println!("{}", lang.ctrl_c());
    println!();

    let mut reconnect_tick = tokio::time::interval(Duration::from_secs(30));
    reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut port_refresh_tick = tokio::time::interval(Duration::from_secs(90));
    port_refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Debounced persistence: burst offline voice/file chunks (50–300 envelopes)
    // coalesce into a single encrypted write per second instead of blocking Swarm on every chunk.
    let mut mail_flush_tick = tokio::time::interval(Duration::from_secs(1));
    mail_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let reconnect_state = app_state.clone();
    let mut relay_mail = RelayMailbox::load(Some(&mailbox_key));
    if !relay_mail.is_empty() {
        let _ = relay_mail.save();
    }
    let mut prekeys = PrekeyDir::load(&prekey_key);
    let mut identified: std::collections::HashSet<PeerId> = std::collections::HashSet::new();
    let mut identify_sent: std::collections::HashSet<PeerId> = std::collections::HashSet::new();
    let mut cbor_peers: HashSet<PeerId> = HashSet::new();
    let mut forward_rate = ForwardRateLimit {
        by_prev: HashMap::new(),
        global: (std::time::Instant::now(), 0),
    };
    let mut onion_dir: HashMap<PeerId, OnionPeer> = HashMap::new();
    let mut pending_onion: HashMap<PeerId, Vec<V1Packet>> = HashMap::new();
    let mut onion_eph_seen = crate::onion::EphReplay::default();
    let mut onion_v2_seen = void_onion::OnionReplay::new();
    let mut listen_addrs: Vec<Multiaddr> = Vec::new();
    let mut onion_gossiped: HashSet<PeerId> = HashSet::new();
    let mut peer_remote_addrs: HashMap<PeerId, Multiaddr> = HashMap::new();
    tracing::info!("offline relay mailbox: {} slots on disk", relay_mail.slot_count());

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                if let Err(e) = relay_mail.flush_if_dirty() {
                    tracing::warn!(?e, "relay: failed to flush offline mailbox on shutdown");
                }
                println!("{}", lang.stopping());
                break;
            }
            _ = mail_flush_tick.tick() => {
                if let Err(e) = relay_mail.flush_if_dirty() {
                    tracing::warn!(?e, "relay: failed to flush offline mailbox");
                }
            }
            _ = port_refresh_tick.tick() => {
                if relay_mail.purge_expired(crate::relay_mailbox::now_secs()) {
                    relay_mail.mark_dirty();
                    let _ = relay_mail.flush_if_dirty();
                    tracing::debug!("relay: expired offline mail purged");
                }
                prekeys.purge(void_envelope::offline_mail::prekey_unix_now());
                if onion_mat
                    .rotate_if_due(Path::new(crate::onion::ONION_KEY_FILE))
                    .unwrap_or(false)
                {
                    onion_pk = onion_mat.pk();
                    local_onion_sig = crate::onion::sign_onion_pk(
                        &reconnect_state.keypair,
                        local_peer_id,
                        &onion_pk,
                    )
                    .unwrap_or_default();
                    local_sig2 = reconnect_state
                        .keypair
                        .sign(&crate::onion::desc_message(
                            local_peer_id,
                            &onion_pk,
                            onion_mat.epoch,
                            onion_mat.not_after,
                            &onion_mat.operator,
                        ))
                        .unwrap_or_default();
                    onion_gossiped.clear();
                    let reach = reconnect_state.reach.read().await;
                    let self_addrs = advertised_self_addrs(
                        &listen_addrs,
                        &reach.host,
                        reach.libp2p_port,
                        local_peer_id,
                    );
                    let packet = onion_directory_packet(
                        local_peer_id,
                        onion_pk,
                        &local_onion_sig,
                        onion_mat.epoch,
                        onion_mat.not_after,
                        &onion_mat.operator,
                        &local_sig2,
                        &self_addrs,
                        &onion_dir,
                    );
                    drop(reach);
                    let peers: Vec<PeerId> = swarm
                        .connected_peers()
                        .copied()
                        .filter(|p| *p != local_peer_id)
                        .collect();
                    for p in peers {
                        let _ = rr_send(&mut swarm, &p, packet.clone(), &cbor_peers);
                        onion_gossiped.insert(p);
                    }
                    tracing::info!(epoch = onion_mat.epoch, "onion: hop key rotated");
                }
                let fresh = port_pub::discover(libp2p_port, seed_port).await;
                let mut w = reconnect_state.reach.write().await;
                if w.libp2p_port != fresh.libp2p_port
                    || w.seed_port != fresh.seed_port
                    || w.host != fresh.host
                {
                    info!(
                        "reachability updated: host={} libp2p={} seed={} ({})",
                        fresh.host, fresh.libp2p_port, fresh.seed_port, fresh.source
                    );
                    sync_external_addrs(&mut swarm, &fresh.host, fresh.libp2p_port);
                    *w = fresh;
                }
            }
            _ = reconnect_tick.tick() => {
                let connected: std::collections::HashSet<PeerId> =
                    swarm.connected_peers().copied().collect();
                let known = reconnect_state.store.all().await;
                for (pid, addrs) in group_seed_entries(&known) {
                    if pid == local_peer_id || connected.contains(&pid) {
                        continue;
                    }
                    for addr in &addrs {
                        swarm.behaviour_mut().kad.add_address(&pid, addr.clone());
                    }
                    dial_peer_best_effort(&mut swarm, pid, addrs);
                }
            }
            ev = swarm.select_next_some() => {
                match ev {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if !listen_addrs.contains(&address) {
                            listen_addrs.push(address.clone());
                        }
                        if !addr_is_quic(&address) && addr_is_public_routable(&address) {
                            swarm.add_external_address(address.clone());
                        }
                        tracing::info!(%address, "listening");
                    }
                    SwarmEvent::ConnectionEstablished {
                        peer_id,
                        connection_id,
                        endpoint,
                        num_established,
                        ..
                    } => {
                        let remote = endpoint.get_remote_address().clone();
                        // Не плодим десятки параллельных QUIC/TCP-соединений с одним пиром
                        // (например, при взаимном dial между двумя нодами).
                        if u32::from(num_established) > 1
                            && (addr_is_quic(&remote) || u32::from(num_established) > 2)
                        {
                            tracing::debug!(
                                %peer_id,
                                n = u32::from(num_established),
                                quic = addr_is_quic(&remote),
                                "closing duplicate peer connection"
                            );
                            let _ = swarm.close_connection(connection_id);
                            continue;
                        }
                        let replace = peer_remote_addrs
                            .get(&peer_id)
                            .is_none_or(|prev| {
                                !addr_is_public_routable(prev) && addr_is_public_routable(&remote)
                            });
                        if replace {
                            peer_remote_addrs.insert(peer_id, remote);
                        }
                        tracing::debug!("connection established");
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        tracing::debug!(remaining = num_established, "connection closed");
                        if num_established == 0 {
                            onion_gossiped.remove(&peer_id);
                            identified.remove(&peer_id);
                            identify_sent.remove(&peer_id);
                            cbor_peers.remove(&peer_id);
                            peer_remote_addrs.remove(&peer_id);
                        }
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        tracing::debug!("identify received");
                        identified.insert(peer_id);
                        if swarm.external_addresses().next().is_none() {
                            if let Some(ext) =
                                external_addr_from_observed(&info.observed_addr, libp2p_port)
                            {
                                tracing::info!(%ext, "external address learned from Identify");
                                swarm.add_external_address(ext);
                            }
                        }
                        if crate::onion::agent_announces_cbor(&info.agent_version) {
                            cbor_peers.insert(peer_id);
                        }
                        if identify_sent.contains(&peer_id) {
                            flush_pending_onion(&mut swarm, &mut pending_onion, peer_id, &cbor_peers);
                        }
                        let listen_copy = info.listen_addrs.clone();
                        for addr in info.listen_addrs {
                            if !addr_is_quic(&addr) && addr_is_public_routable(&addr) {
                                swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
                            }
                            if let Some(port) = tcp_port_from_multiaddr(&addr) {
                                let pid_b58 = peer_id.to_base58();
                                reconnect_state
                                    .store
                                    .update_libp2p_port(&pid_b58, port)
                                    .await;
                            }
                        }
                        if let Some(pk) = crate::onion::parse_pk_from_agent(&info.agent_version) {
                            let sig = crate::onion::parse_osig_from_agent(&info.agent_version)
                                .filter(|s| crate::onion::verify_onion_pk_sig(peer_id, &pk, s));
                            let epoch = crate::onion::parse_epoch_from_agent(&info.agent_version)
                                .unwrap_or(0);
                            let not_after = crate::onion::parse_until_from_agent(&info.agent_version)
                                .unwrap_or(0);
                            let operator = crate::onion::parse_op_from_agent(&info.agent_version)
                                .unwrap_or_default();
                            let now = crate::onion::unix_now();
                            let sig2 = crate::onion::parse_osig2_from_agent(&info.agent_version)
                                .filter(|s| {
                                    crate::onion::desc_fresh(epoch, not_after, now)
                                        && crate::onion::verify_onion_desc(
                                            peer_id, &pk, epoch, not_after, &operator, s,
                                        )
                                });
                            let learned_epoch = if sig2.is_some() { epoch } else { 0 };
                            let mut peer_addrs = listen_copy;
                            let has_public_tcp = peer_addrs
                                .iter()
                                .any(|a| !addr_is_quic(a) && addr_is_public_routable(a));
                            if !has_public_tcp {
                                let peer_tcp_port = peer_addrs
                                    .iter()
                                    .find_map(tcp_port_from_multiaddr)
                                    .unwrap_or(4001);
                                if let Some(remote) = peer_remote_addrs.get(&peer_id) {
                                    if let Some(pub_tcp) =
                                        public_tcp_from_remote(remote, peer_tcp_port)
                                    {
                                        peer_addrs.push(pub_tcp);
                                    }
                                }
                            }
                            let dir_changed = remember_onion_peer(
                                &mut onion_dir,
                                peer_id,
                                LearnedHop {
                                    pk,
                                    sig,
                                    epoch: learned_epoch,
                                    not_after,
                                    operator,
                                    sig2,
                                },
                                peer_addrs,
                            );
                            tracing::debug!("onion: learned hop key");
                            if dir_changed {
                                let reach = reconnect_state.reach.read().await;
                                let self_addrs = advertised_self_addrs(
                                    &listen_addrs,
                                    &reach.host,
                                    reach.libp2p_port,
                                    local_peer_id,
                                );
                                let packet = onion_directory_packet(
                                    local_peer_id,
                                    onion_pk,
                                    &local_onion_sig,
                                    onion_mat.epoch,
                                    onion_mat.not_after,
                                    &onion_mat.operator,
                                    &local_sig2,
                                    &self_addrs,
                                    &onion_dir,
                                );
                                let clients: Vec<PeerId> = swarm
                                    .connected_peers()
                                    .copied()
                                    .filter(|p| {
                                        *p != local_peer_id && !onion_dir.contains_key(p)
                                    })
                                    .collect();
                                for c in clients {
                                    let _ = rr_send(&mut swarm, &c, packet.clone(), &cbor_peers);
                                    onion_gossiped.insert(c);
                                }
                            }
                        } else if !crate::onion::is_bootstrap_agent(&info.agent_version)
                            && onion_gossiped.insert(peer_id)
                        {
                            let reach = reconnect_state.reach.read().await;
                            let self_addrs = advertised_self_addrs(
                                &listen_addrs,
                                &reach.host,
                                reach.libp2p_port,
                                local_peer_id,
                            );
                            let packet = onion_directory_packet(
                                local_peer_id,
                                onion_pk,
                                &local_onion_sig,
                                onion_mat.epoch,
                                onion_mat.not_after,
                                &onion_mat.operator,
                                &local_sig2,
                                &self_addrs,
                                &onion_dir,
                            );
                            let _ = rr_send(&mut swarm, &peer_id, packet, &cbor_peers);
                        }
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Identify(identify::Event::Sent { peer_id, .. })) => {
                        tracing::debug!("identify sent");
                        identify_sent.insert(peer_id);
                        if identified.contains(&peer_id) {
                            flush_pending_onion(&mut swarm, &mut pending_onion, peer_id, &cbor_peers);
                        }
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Identify(identify::Event::Error { .. })) => {
                        tracing::debug!("identify error");
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Relay(e)) => {
                        match &e {
                            relay::Event::ReservationReqAccepted { .. } => {
                                tracing::debug!("relay: reservation accepted");
                            }
                            relay::Event::ReservationReqDenied { status, .. } => {
                                tracing::debug!(?status, "relay: reservation denied");
                            }
                            relay::Event::CircuitReqDenied { status, .. } => {
                                tracing::debug!(?status, "relay: circuit denied");
                            }
                            relay::Event::CircuitReqAccepted { .. } => {
                                tracing::debug!("relay: circuit accepted");
                            }
                            _ => tracing::debug!(?e, "relay event"),
                        }
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Kad(kad::Event::RoutingUpdated { peer, .. })) => {
                        tracing::debug!(%peer, "kad routing updated");
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Kad(_)) => {}
                    SwarmEvent::Behaviour(BootBehaviourEvent::Autonat(e)) => {
                        tracing::debug!(?e, "autonat event");
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::Ping(_)) => {}
                    SwarmEvent::Behaviour(BootBehaviourEvent::RequestResponse(
                        libp2p::request_response::Event::Message { peer, message, .. },
                    )) => {
                        if let libp2p::request_response::Message::Request { request, channel, .. } =
                            message
                        {
                            let inbound_cbor = request.cbor;
                            let request = request.packet;
                            if let V1Packet::Hello { caps, .. } = &request {
                                if caps & HELLO_CAP_CBOR != 0 {
                                    cbor_peers.insert(peer);
                                } else {
                                    cbor_peers.remove(&peer);
                                }
                            }
                            match rr_class(&request) {
                                RrClass::Mail => dispatch_mail(
                                    &mut swarm,
                                    channel,
                                    peer,
                                    request,
                                    inbound_cbor,
                                    &mut relay_mail,
                                    &mut prekeys,
                                ),
                                RrClass::Onion => {
                                    dispatch_onion(
                                        &mut swarm,
                                        channel,
                                        peer,
                                        request,
                                        inbound_cbor,
                                        &reconnect_state,
                                        local_peer_id,
                                        &listen_addrs,
                                        &mut onion_mat,
                                        &mut onion_eph_seen,
                                        &mut onion_v2_seen,
                                        &mut onion_dir,
                                        &mut pending_onion,
                                        &identified,
                                        &identify_sent,
                                        &mut forward_rate,
                                        &cbor_peers,
                                        &mut relay_mail,
                                    )
                                    .await;
                                }
                                RrClass::Live => {
                                    drop(channel);
                                    tracing::debug!(
                                        %peer,
                                        "relay: ignoring live Encrypted (not a chat forwarder)"
                                    );
                                }
                                RrClass::Noted => drop(channel),
                                RrClass::Unsupported => {
                                    drop(channel);
                                    tracing::debug!("relay: unsupported frame, request closed");
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(BootBehaviourEvent::RequestResponse(
                        libp2p::request_response::Event::OutboundFailure { peer, error, .. },
                    )) => {
                        tracing::debug!(%peer, ?error, "chat RR outbound failure");
                    }
                    _ => {}
                }
            }
        }
    }

    seed_task.abort();
    Ok(())
}

#[cfg(test)]
mod node_net_tests {
    use super::*;

    #[test]
    fn public_routable_filters_private_loopback_and_cgnat() {
        let bad = [
            "/ip4/127.0.0.1/tcp/50001",
            "/ip4/192.168.31.153/tcp/50001",
            "/ip4/172.17.112.1/tcp/50001",
            "/ip4/10.0.0.5/tcp/4001",
            "/ip4/100.64.0.1/tcp/4001",
            "/ip4/169.254.1.1/tcp/4001",
            "/ip4/0.0.0.0/tcp/4001",
            "/ip6/::1/tcp/50001",
            "/ip6/fe80::1/tcp/50001",
            "/ip6/fc00::1/tcp/50001",
            "/ip4/147.78.64.22/tcp/4001/p2p/12D3KooWBPLbLPKy3s6u4b1WEfxz1qzHNWKfRAYPP5siQoEcEaMr/p2p-circuit/p2p/12D3KooWEsSNkreAC4yRNU8Ht5i9SqhBv8jEmktbjF9JG4AT4mV3",
        ];
        for s in bad {
            let ma: Multiaddr = s.parse().unwrap();
            assert!(!addr_is_public_routable(&ma), "expected non-public: {s}");
        }
        let good = [
            "/ip4/147.78.64.22/tcp/4001",
            "/ip4/157.22.192.234/tcp/4001",
            "/dns4/node.example.com/tcp/4001",
        ];
        for s in good {
            let ma: Multiaddr = s.parse().unwrap();
            assert!(addr_is_public_routable(&ma), "expected public: {s}");
        }
    }

    #[test]
    fn external_addr_from_observed_rewrites_port_and_skips_lan() {
        let obs: Multiaddr = "/ip4/147.78.64.22/tcp/54321".parse().unwrap();
        assert_eq!(
            external_addr_from_observed(&obs, 4001).unwrap().to_string(),
            "/ip4/147.78.64.22/tcp/4001"
        );
        let lan: Multiaddr = "/ip4/192.168.31.153/tcp/50001".parse().unwrap();
        assert!(external_addr_from_observed(&lan, 4001).is_none());
    }

    #[test]
    fn parse_join_seed_env_handles_isolated_and_addr() {
        assert_eq!(parse_join_seed_env(""), "");
        assert_eq!(parse_join_seed_env("   "), "");
        assert_eq!(parse_join_seed_env("isolated"), "");
        assert_eq!(parse_join_seed_env("ISOLATED"), "");
        assert_eq!(parse_join_seed_env("none"), "");
        assert_eq!(
            parse_join_seed_env(" 198.51.100.10:4010 "),
            "198.51.100.10:4010"
        );
        assert_eq!(
            parse_join_seed_env("seed.example.com"),
            "seed.example.com"
        );
    }

    #[test]
    fn remember_onion_peer_appends_p2p_and_prefers_public_addrs() {
        let local = PeerId::from(libp2p::identity::Keypair::generate_ed25519().public());
        let peer_kp = libp2p::identity::Keypair::generate_ed25519();
        let peer = PeerId::from(peer_kp.public());
        let pk = [7u8; 32];
        let sig = crate::onion::sign_onion_pk(&peer_kp, peer, &pk).unwrap();
        let mut dir = HashMap::new();
        remember_onion_peer(
            &mut dir,
            peer,
            LearnedHop {
                pk,
                sig: Some(sig),
                epoch: 0,
                not_after: 0,
                operator: String::new(),
                sig2: None,
            },
            [
                "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
                "/ip4/10.0.0.5/tcp/4001".parse().unwrap(),
                "/ip4/194.87.52.4/udp/4001/quic-v1".parse().unwrap(),
                "/ip4/194.87.52.4/tcp/4001".parse().unwrap(),
            ],
        );
        let entry = dir.get(&peer).expect("peer stored");
        assert_eq!(entry.addrs.len(), 1);
        assert_eq!(
            entry.addrs[0].to_string(),
            format!("/ip4/194.87.52.4/tcp/4001/p2p/{peer}")
        );

        let pkt = onion_directory_packet(local, [1u8; 32], &[], 0, 0, "", &[], &[], &dir);
        let V1Packet::BootstrapGossip { addrs, onion_keys } = pkt else {
            panic!("expected BootstrapGossip");
        };
        let hint = onion_keys
            .iter()
            .find(|h| h.peer_id == peer.to_string())
            .expect("neighbor hint");
        assert_eq!(
            hint.addrs,
            vec![format!("/ip4/194.87.52.4/tcp/4001/p2p/{peer}")]
        );
        assert!(addrs.contains(&format!("/ip4/194.87.52.4/tcp/4001/p2p/{peer}")));
    }

    #[test]
    fn public_tcp_from_remote_handles_quic_and_skips_private() {
        let quic: Multiaddr = "/ip4/194.87.52.4/udp/46173/quic-v1".parse().unwrap();
        assert_eq!(
            public_tcp_from_remote(&quic, 4001).unwrap().to_string(),
            "/ip4/194.87.52.4/tcp/4001"
        );
        let lan: Multiaddr = "/ip4/192.168.1.10/udp/46173/quic-v1".parse().unwrap();
        assert!(public_tcp_from_remote(&lan, 4001).is_none());
    }
}
