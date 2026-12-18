# VOID bootstrap / DNS-Seed node

No web UI. The Rust crate version is 0.3.0. Both libp2p Identify and the
encrypted seed handshake advertise `void-bootstrap-node/0.4`. The node asks for a language,
then for a network entry point, and runs as:

1. **libp2p bootstrap / relay** (`/void/v1` + `/void/kad/1.0.0`) — TCP/UDP **4001** by default.
2. **Offline mail / prekey** — store-and-forward on `/void/chat/1.0.0` (`relay_mailbox.bin`). The frame is JSON or CBOR; the `ct` body is opaque either way. The file on disk is encrypted (see [Offline mail](#offline-mail) and [Chat wire](#chat-wire)).
3. **DNS-Seed server** — separate TCP port **4010**, hands other VOID nodes
   an encrypted list of known peers over `/void-seed/v1`.

Seed exchange between nodes is inside AEAD (Ed25519 + PFS). **Client** libp2p traffic (Identify, Circuit Relay, mailbox) is a different layer: chat content is E2EE, routing metadata the node **does see**. This is not anonymous routing and not Tor.

One such node is the normal mode for VOID (discovery, NAT, relay, mailbox). On Circuit Relay it still sees the Alice ↔ Bob pair. Contact queues do not expose the recipient PeerId (the legacy PeerId slot still names the recipient when used). Onion across several independent operators is a separate path, see below.

---

## Requirements

- [Rust](https://rustup.rs/) (stable)
- Public IPv4 (or DNS) and port forwarding on the router:
  - **TCP 4001** and **UDP 4001** — libp2p,
  - **TCP 4010** — seed exchange between nodes.

## Build

```bash
git clone https://github.com/MarshalV/bootstrap_node
cd bootstrap_node
cargo build --release
```

`cargo` fetches `void-frames`, `void-envelope`, `void-onion`, and `void-kad-rules` from [VOID](https://github.com/MarshalV/VOID) branch `spec`. No second checkout next to this repo.

Binary: `target/release/void-bootstrap-node` (on Windows — `.exe`). On a small VPS, building `libp2p` is often killed by lack of RAM or disk: add swap (~2 GiB), use `cargo build --release -j 1`, and do not keep `target/debug` around at the same time.

## Run

```bash
./void-bootstrap-node
```

On a terminal the first prompt is the language (`en` / `ru` / `ch` / `fr`),
unless `VOID_LANG` is set or `void.lang` already has a choice and stdin is
not a TTY. The join prompt comes after the banner (English locale shown):

```
=== VOID bootstrap (seed + relay + DNS-Seed) ===
PeerId:       12D3KooW...
libp2p port:  4001 (env LISTEN_PORT)
seed  port:   4010 (env SEED_PORT)
public host:  <host>            # shown when configured or discovered
known nodes:  0 (loaded from known_nodes.json)
onion pk:     <64 hex>

Enter IP[:port] of another VOID node to join the network
  (Enter — isolated network; default port 4010):
```

Two modes.

### Isolated network

Just press **Enter**. The node starts its own listeners and can
serve VOID clients and accept inbound seed connections. It does not
dial anyone. This is the right mode for the **first** node in a network.

### Joining an existing network

Enter another VOID node / DNS-Seed address: `198.51.100.10` or `198.51.100.10:4010`,
or `seed.example.com:4010`. The node then:

1. opens a TCP connection,
2. runs the encrypted `/void-seed/v1` handshake,
3. checks that the far side is a VOID node
   (Ed25519 signature over the ephemeral keys, PeerId, and timestamp),
4. sends our known-peer list,
5. receives theirs,
6. immediately tries libp2p dials to every received peer and
   runs `kad.bootstrap()` to build the DHT.

The list is saved in `known_nodes.json` next to the binary, so later
starts reconnect without asking again. The name is unchanged, but the
bytes are a sealed blob (`VNS1`, HKDF info `VOID_KNOWN_NODES_v1`). A
plaintext file from an older build is read once and rewritten sealed.

The first run also creates `bootstrap_peer.key` — **keep it safe**,
it is your `PeerId` and the static Ed25519 key for the seed protocol.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_PORT` | `4001` | libp2p port (TCP + UDP/QUIC). |
| `SEED_PORT` | `4010` | Encrypted seed-protocol port. |
| `SEED_BIND` | `0.0.0.0:$SEED_PORT` | Seed server bind address. |
| `PUBLIC_HOST` | — | Public host/IP for clients (optional; CloudPub/UPnP may fill it in) |
| `PUBLIC_LIBP2P_PORT` | — | External libp2p TCP port if it differs from `LISTEN_PORT` |
| `PUBLIC_SEED_PORT` | — | External seed TCP port if it differs from `SEED_PORT` |
| `AUTO_PORT_FORWARD` | `0` | `1`/`true`/`yes`/`on` — request UPnP **TCP** mapping of `LISTEN_PORT` and `SEED_PORT` (3600 s lease; read-only UPnP gateway scan still runs when `0`) |
| `CLOUDPUB_CONFIG` | auto-search | Path to CloudPub (`clo`) config; if unset, searches `~/.config/cloudpub/client.toml`, `%APPDATA%/cloudpub/client.toml`, `/etc/cloudpub/config.toml`, `C:/ProgramData/cloudpub/client.toml` |
| `CLOUDPUB_AUTO_PUBLISH` | `0` | `1`/`true`/`yes`/`on` — `clo register tcp …` + `clo run` for libp2p and seed (`clo ls` / config discovery still runs when `0`) |
| `VOID_OPERATOR` | — | Operator label advertised as `;op=<label>` in Identify (up to 32 bytes; `;` and control chars stripped) |
| `VOID_JOIN_SEED` | — | Non-interactive startup join address `IP[:port]` (skips the join prompt; empty / `isolated` / `none` = isolated network) |
| `RUST_LOG` | `info` | tracing log level. |
| `VOID_LANG` | — | Startup language: `en`, `ru`, `ch`, or `fr`. Otherwise `void.lang`, then the prompt |

## Protocol `/void-seed/v1` — on the wire

```
    Client (node A)                                Server (node B)
        |                                               |
        |  msg1 = e_c_pub (32 random-looking bytes)     |
        | --------------------------------------------> |
        |                                               |
        |  msg2 = e_s_pub || AEAD(k1, n=0, auth_s)      |
        | <-------------------------------------------- |
        |                                               |
        |  msg3 = AEAD(k2, n=0, auth_c || request)      |
        | --------------------------------------------> |
        |                                               |
        |  msg4 = AEAD(k2, n=1, SeedDelivery)           |
        | <-------------------------------------------- |
```

- Key exchange: ephemeral **X25519** (PFS, keys discarded after the session).
- Key derivation: `HKDF-SHA-512` with `salt = "/void-seed/v1" || e_c || e_s` →
  64 bytes, first 32 are `k1`, next 32 are `k2`. All later messages
  are `ChaCha20-Poly1305` (AEAD, 96-bit nonce = counter, `aad="/void-seed/v1"`).
- Authentication: the static `Ed25519` key (same as the libp2p `PeerId`)
  on both sides signs `"/void-seed/v1|<dir>|e_c||e_s||own PeerId||timestamp"`;
  the client also appends the server PeerId. Timestamp is checked with a ±5 min window.
  `agent_version` inside that AEAD is `void-bootstrap-node/0.4` (same constant as Identify).
  `protocol_version = "/void/v1"` inside AEAD is a version marker, not access
  control: any running instance of this program can produce it. An old node
  will not complete handshake with this signature.
- msg4 plaintext is bincode `SeedDelivery`: `confirm_ts`, the server’s
  Ed25519 confirmation over `"/void-seed/v1|both|…"`, and `SeedResponse`
  (the peer list is inside `response`). A raw peer list does not finish
  the handshake. The confirmation timestamp window is ±300 seconds.
- A passive observer sees only 32 “random” bytes and then
  an encrypted stream. Neither PeerId, nor the node list, nor the
  `/void/v1` marker appears in the clear.

## Connecting a regular VOID client

Unchanged — for VOID clients this node is still a valid libp2p seed.
Line for `void-bootstrap.txt`:

```
/ip4/<YOUR_PUBLIC_IP>/tcp/4001/p2p/<PEER_ID>
```

## Linux packaging and deployment scripts

- `scripts/build-linux-deb.sh` — builds the release binary and packages `dist/void-bootstrap-node_<version>_<arch>.deb` (installs `/usr/bin/void-bootstrap-node`, systemd unit `void-bootstrap-node.service`, user `voidnode`, `/etc/void-node/void-node.env`, and `/var/lib/void-node`). Supports `--build-only`, `--pack-only`, `TARGET` (e.g. `aarch64-unknown-linux-gnu`), and `DEB_ARCH`.
- `scripts/deploy-node.sh` — builds (unless `--no-build`), configures language and network mode (isolated network vs. joining an existing `IP[:port]` seed), and starts/restarts the node via `systemctl` (updating `VOID_LANG`/`VOID_JOIN_SEED` in the unit's `EnvironmentFile` or drop-in) or `nohup` (writing `node.log` / `node.log.1` and `node.pid`).

Run via `bash scripts/deploy-node.sh` so `chmod +x` does not dirty the git working tree before `git pull`.

### Deploying on a new server (first run)

Interactive (prompts for data directory `/var/lib/void-node`, language, and isolated vs. join address):

```bash
bash scripts/deploy-node.sh
```

Non-interactive — create `/var/lib/void-node`, generate a new identity (`bootstrap_peer.key` / `onion.key`), build, and join an existing VOID node (default seed port `4010`):

```bash
bash scripts/deploy-node.sh --init --join <SEED_NODE_IP> --lang ru
```

Or start a standalone (isolated) first node:

```bash
bash scripts/deploy-node.sh --init --isolated --lang ru
```

### Connecting an already-built node to another VOID node

```bash
bash scripts/deploy-node.sh --no-build --join <SEED_NODE_IP>
```

Make sure the firewall allows **TCP/UDP 4001** (libp2p) and **TCP 4010** (`/void-seed/v1`) on **both** the seed node and the new node. On success the script logs `подключение к сети через <SEED_NODE_IP>: УСПЕХ` (or `SUCCESS`), and the nodes exchange `BootstrapGossip` and onion keys automatically.

### `deploy-node.sh` flags and environment variables

- Flags: `--init`, `--no-build`, `--isolated`, `--join <IP[:port]>`, `--lang <en|ru|ch|fr>`.
- Environment variables: `NODE_BIN`, `DATA_DIR` (auto-detected from `/opt/void-bootstrap-node/data` or `/var/lib/void-node`), `VOID_JOIN_SEED` / `JOIN_SEED`, `VOID_LANG`, `RUST_LOG` (default `debug`), `CARGO_OFFLINE`, `STOP_TIMEOUT`, `USE_SYSTEMD` (`auto|1|0`), `INSTALL_BIN`, `ALLOW_NEW_IDENTITY` (`1` to create a new `bootstrap_peer.key`), and `EXPECTED_PEER_ID` (optional check against a pinned PeerId).

## Running in the background (Windows)

NSSM:

- path to `target\release\void-bootstrap-node.exe`,
- working directory — the folder with the binary, `bootstrap_peer.key`, and `known_nodes.json`,
- set `PUBLIC_HOST` in the NSSM panel so the node can advertise itself.

The terminal prompt does not work under NSSM — run once by hand,
press `Enter` (isolated network) or type the address, then register
the service without that step, relying on saved `known_nodes.json`.
In service mode the node skips the interactive step (closed stdin
returns an empty line → isolated mode, and it restores connections from
`known_nodes.json`).

## What the operator of this node sees

Client chat is **not** forwarded as plaintext (live-session `V1Packet::Encrypted` is ignored). Circuit Relay forwards opaque bytes. The node is still on the path, not a hole in the wall.

```
Alice
  │  E2EE
  ▼
this node (Relay / Bootstrap)
  │
  ▼
Bob
```

At `RUST_LOG=info` (the default) the process does not print a client PeerId, a client IP, or circuit `src` / `dst`. Those events are `debug`. The reservation itself still has both ends. This table is that view. It is not gossip.

| Observation | Source |
|-------------|--------|
| Client IP + PeerId | the Noise connection. `connection established` is `debug` and does not print them |
| Alice ↔ Bob | Circuit Relay reservation. The node still has `src` and `dst`. `relay: circuit accepted` is `debug` and does not print them |
| time and volume | connection duration, relay bytes |
| offline mail | a queue log is `queue=` (first 8 bytes of the id, hex) and `bucket=65536`. No recipient and no uploader. A PeerId slot names the recipient and the size; the connection PeerId is not stored as the uploader. That slot is returned on direct TCP when the TCP peer is the recipient, OR directly / over an onion exit after `MailboxChallengeRequest` → signed `OfflineMailboxQuery` (`VOID_MAILBOX_QUERY_v1`). `PrekeyGet` returns one one-time key and erases it (owner self-check uses `peek`). The pool is in `node_prekeys.bin`, not in the DHT value |

E2EE protects content. The reservation row is the pair: `Alice → this node → Bob` still links sender and recipient. The mailbox row does not. A queue is not fetched because the TCP peer matches, and the uploader is not the connection PeerId.

Several copies of this program under **one** operator are ≈ one node for trust. What matters is independence of operators, not process count.

## Offline mail

New mail is a contact queue. `CreateQueue` registers `queue_id`, the owner public key, the write token, and the owner’s signature. `QueueStore` is one blob of exactly 64 KiB; the node checks the write proof before it stores the blob. `QueueChallengeRequest` returns `QueueChallenge` or `Ack`. `QueueQuery` returns `QueueDeliver` only after the owner signature on `VOID_QUEUE_QUERY_V1` matches. That check is outside the function that pops the batch.

A client with a 2+-hop v2 onion route prefers sending `OfflineMailboxStore` and signed `OfflineMailboxQuery` through `mailbox onion` (`Onion2` tag `4`) so the storage node does not see the client IP; on a 1-node network with a live queue grant and direct TCP, the client sends `QueueStore`. A `OfflineMailboxStore` is kept in the PeerId slot for 7 days, without the uploader id. That slot is readable on direct TCP when `recipient` is the TCP peer, OR (directly or via an onion exit) after `MailboxChallengeRequest` → `MailboxChallenge` → signed `OfflineMailboxQuery` (`VOID_MAILBOX_QUERY_v1`, `±120 s` window, single-use nonce). An unsigned or foreign query gets `Ack` and does not touch the slot. The previous hop on an onion exit is never treated as the owner.

| Rule | Value |
|------|-------|
| Who can fetch a queue | the owner key from `CreateQueue`, after a challenge. The TCP peer is not the recipient |
| Queue lifetime | `expiry` from `CreateQueue`, at most 14 days. Checked on store, on deliver, and every 90 s |
| One queue | up to 1024 blobs and 64 MiB. A full queue drops the oldest blob |
| Queue ceiling | at most 4096 queues. A new id past that is refused; an existing queue still accepts a valid proof |
| `QueueStore` log | `queue=<8 bytes hex> bucket=65536`. No recipient, no TCP peer |
| Legacy PeerId slot | 7 days from accept. Up to 1024 envelopes and 32 MiB per slot; uploader PeerId is not stored. Direct fetch pops up to `512 KiB`; onion exit pops up to `62 KiB` JSON (`take_legacy_for_onion`, prioritizing small envelopes `≤ 12 KiB` ahead of bulk chunks) after `VOID_MAILBOX_QUERY_v1` signature |
| One old `Store` frame | `Ack` when the letter is kept. An empty `OfflineMailboxDeliver` means the slot was refused |
| Prekey | `PrekeyPut` is stored only when the Noise peer is the claimed owner and `void-envelope` accepts the signature, the expiry, and any one-time keys (at most 16; refused `PrekeyPut` / `CreateQueue` / `QueueStore` reply with an empty `QueueDeliver`). For another peer, `PrekeyGet` removes one OPK, erases it, and saves before returning `PrekeyOffer`; an empty OPK pool still returns the signed prekey with `opk = None`. When the owner queries their own `peer_id`, the node uses `peek` and does **not** burn an OPK. An id already handed out is not returned again; an expired signed prekey drops the rest of the pool |

`relay_mailbox.bin` is encrypted with ChaCha20-Poly1305, key from `bootstrap_peer.key` (HKDF, `VOID_MAILBOX_v1`). The file label is `VRM3`; `VRM2` is still read. Queue slot names are `mailbox_slot` of the queue id in hex, not a PeerId. An operator who has `bootstrap_peer.key` can decrypt the file; someone who stole only the file cannot. After decryption a queue slot has the owner key, the write token, and the blobs — no recipient string.

`node_prekeys.bin` uses the same AEAD and a different HKDF info, `VOID_PREKEY_v1`. The record is the signed prekey, `kem_ek`, and the one-time pool. A restart keeps what has not been handed out. Clients seal new mail to this prekey. Without a sealable prekey the client does not build an envelope. The key derived from the recipient PeerId opens letters that were already sealed to it.

Kademlia `put` on this node keeps a signed `/void/prekey/<PeerId>` whose expiry is at most 30 days. A new `/void/mailbox/<PeerId>` put is refused: with contact queues that key would be a second mailbox addressed by PeerId. A mailbox record already in the store is not deleted and expires with its own TTL. There is no `/void/queue/` key. A one-time key (`/void/opk/`) is rejected and is not added to the prekey value. Provider records (`start_providing`) are unchanged. The value check for a prekey is `void-kad-rules`, the same one the desktop uses.

## Chat wire

`/void/chat/1.0.0` carries the client's `V1Packet` from `void-frames` (Hello, queue, mailbox, mailbox challenge, prekey, onion, `Ack`). Request body at most 4 MiB, response at most 16 MiB. Field limits are the crate's. A frame this node does not serve (`Encrypted`, `DialBack`, etc.) closes the request and is not answered with `Ack`. The client already treats a mailbox `Ack` as a stored letter. `Hello` only records the CBOR bit and closes without `Ack`. An inbound onion packet (`Onion`, `Onion2`, `OnionDrop`) gets a short `Ack`.

The node reads JSON and CBOR on every frame:

1. content-type `VC\x01\x01` then JSON, or `VC\x01\x02` then CBOR;
2. else CBOR magic `d9 d9 f7`, then the CBOR value;
3. else the first byte: `{`, `[`, `"`, or whitespace is JSON, anything else is CBOR.

`Vec<u8>` (`ct`, `ciphertext`, signatures) is a CBOR byte string. Fixed arrays `[u8; N]` stay arrays of numbers, so a JSON client and the bincode mailbox file still match. A reply uses the encoding of the request.

This process does not send Hello. It announces `HELLO_CAP_CBOR` as `;cbor=1` at the end of the Identify agent string. A current client switches later requests to CBOR after it sees that tag. A client or node without the announcement keeps receiving JSON. Outbound frames this node starts (onion directory, a forwarded cell) are CBOR only when that next peer announced the capability, in its agent tag or in a Hello with bit `2`.

## Onion hop (`VOID_ONION_v1` and `v2`)

VOID clients wrap live chat (Hello / small Encrypted / Ack) and offline mailbox frames in onion cells. This node peels **one** layer. When `next` is another peer, it forwards. The inner frame is sent only after **two-way Identify** (`Identify::Received` and `Identify::Sent`) with `next` has completed; a connection that is merely established stays queued until both directions finish. Forwarding someone else’s cell is limited to 600 cells per minute from the previous hop and 6000 per minute overall. A mailbox reply is not counted against that hop. Logs do not record `next` or `src`.

When `next` is this node, the cell is the mailbox exit. v2 opens the deliver seal, runs the same queue and mailbox operations as a direct `/void/chat` request (`OfflineMailboxStore`, `MailboxChallengeRequest`, signed `OfflineMailboxQuery`, `CreateQueue`, `QueueStore`, `QueueChallengeRequest`, `QueueQuery`), and wraps the reply (`Deliver`, `MailboxChallenge`, `QueueChallenge`, an empty refusal, or `Ack`) into a new cell along the return path stored in the seal (`reply_hops[0]`). The request that carried the inbound cell is still a short `Ack`, with no mailbox body. The previous hop’s PeerId is **never** treated as the owner: an unsigned `OfflineMailboxQuery` is denied (`Ack`), whereas a signed `OfflineMailboxQuery` verified via `MailboxChallengeRequest` → `MailboxChallenge` (`VOID_MAILBOX_QUERY_v1`) drains up to `62 KiB` JSON (`take_legacy_for_onion`, prioritizing small envelopes `≤ 12 KiB` ahead of bulk chunks). If the reply does not fit the return cell or cannot be sent, the popped query batch (queue or legacy slot) is put back (`undo_box`). v1 has no return path in the seal, so a store may stay and a query is not consumed. A top-level `OnionDrop` is ignored (no forwarding) and answered with `Ack`.

v1 is the JSON cell. The inner packet is re-serialized: `Hello.caps`, `ts`, and `nonce` are **kept**. New clients sign those three fields; stripping `caps` makes the onion Hello fail.

v2 is a fixed cell of 2, 16, or 64 KiB (`Onion2`). This node decrypts slot 0 and XORs the body. A hop forwards the same-length cell. The exit runs the mailbox, as above, and does not learn the sender from the seal. Both the current secret and the previous one are tried, so a cell sent just before rotation still opens.

A repeat is not forwarded and is not run as the mailbox. v1 remembers the ephemeral key for an hour, at most 8192 keys. v2 uses `OnionReplay`: BLAKE2b-128 of that key and the slot ciphertext, for 14 days. The two caches are separate and stay in memory. A restart forgets both.

```
1 node:   Alice → this node → Bob
2+ nodes: Alice → A → B → [C] → Bob
```

The key is advertised in Identify: `void-bootstrap-node/0.4;onion=<64 hex>;osig=<hex>;epoch=<u64>;until=<unix>;op=<label>;osig2=<hex>;cbor=1`. `op` is `VOID_OPERATOR` (up to 32 bytes, no `;`). `;cbor=1` is always present on this build; older clients ignore the tag and keep sending JSON. The outer chat frame to the next hop is CBOR only if that hop announced the same capability. The v1 cell payload inside the seal stays JSON. The public key rotates every 7 days. `onion.key` stores the current secret and the previous one; the previous secret is deleted one day after its `not_after`. A 32-byte `onion.key` from an older build is kept as epoch 1 and given a 7-day expiry, so the advertised key does not jump on the first start. Identify’s agent string is fixed until restart; after a rotation the new descriptor is pushed in `BootstrapGossip`. File `onion.key` next to the binary — do not publish.

`BootstrapGossip` is the neighbor directory, not the mailbox. Whenever this node learns a new or updated neighbor onion descriptor (via Identify or `BootstrapGossip`), it broadcasts an updated `BootstrapGossip` to connected peers so clients discover new v2 hops immediately. The node stores a neighbor’s address when the old hop-key signature checks out, even without a fresh v2 descriptor. An empty `sig2` sets `learned_epoch` to 0, and the addresses are still written. A fresh `sig2` is what updates epoch, expiry, and operator, and only when that epoch is not lower than the one already stored.

A path of one hop still links the two ends: this process sees Alice’s IP and Bob’s PeerId. A middle hop does not. Several **independent** operators are needed before entry and exit are different people. Several copies under one person ≈ one node. Set `VOID_OPERATOR` to a stable label so clients can avoid putting two of your nodes on one path.

Circuit Relay v2 is unchanged. Contact queues are the primary offline mailbox; the legacy PeerId slot (`VRM3` / `VRM2`) still accepts `OfflineMailboxStore` for clients without a queue grant and drains on owner `OfflineMailboxQuery`.

## Security

- `bootstrap_peer.key` — static key. A leak lets someone impersonate
  your node in seed exchange. Keep backups and keep it secret.
- `known_nodes.json` — other nodes’ public addresses, sealed with
  `bootstrap_peer.key` (`VOID_KNOWN_NODES_v1`). Without that key the file
  does not read as JSON. Add it to `.gitignore` if you want.
- `relay_mailbox.bin` — offline mail, encrypted with a key from `bootstrap_peer.key`. Together with the key it shows how many letters wait in each box. Do not publish or share.
- `node_prekeys.bin` — signed prekeys and the one-time pool, encrypted with a different HKDF info (`VOID_PREKEY_v1`). Together with the key it shows which one-time keys are still unissued. Do not publish or share.
- `onion.key` — hop key for `VOID_ONION_v1` and `v2`. A leak peels this node’s layer until the secret is erased (current key: 7 days, previous key: one day after that).
- `void.lang` — saved startup language (`en` / `ru` / `ch` / `fr`), plain text, non-sensitive.

## License

MIT — see [LICENSE](LICENSE).
