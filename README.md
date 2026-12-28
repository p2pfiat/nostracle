# nostracle - nostr based oracle

Oracles are critical for many smart contract applications, including DLC (Discreet Log Contracts).

IP-based oracles are vulnerable: their servers can be blocked or spoofed, which leaves the contracts that depend on them exposed.

nostr allows permissionless oracles. An oracle states the price pair in its profile and publishes its price estimates at a regular interval.
Services that use a nostracle can zap it, which pays the oracle and builds its credibility.

## What it does

nostracle is a **DLC price oracle** for BTC/USD and BTC/EUR that publishes on nostr
using the DLC oracle NIP draft ([#1681](https://github.com/nostr-protocol/nips/pull/1681),
continued in [#2394](https://github.com/nostr-protocol/nips/pull/2394)). The draft has no
final NIP or kind numbers yet; nostracle uses kinds 88/89, as kormir and ddk do. These
kinds are unrelated to the merged NIP-88 (Polls), which uses kinds 1018 and 1068.

| nostr kind | content | tags |
|---|---|---|
| 0  | profile: pairs, schedule, encoding, `lud16` for zaps | |
| 88 | **announcement**: base64 of kormir's `oracle_announcement` bytes (oracle key + one nonce per digit) | `relays`, `title`, `description`, `n`=BTC, `n`=USD/EUR |
| 89 | **attestation**: base64 of kormir's `oracle_attestation` bytes (one signature per binary digit) | `e`=announcement event id, `n`, `n` |

Content bytes are identical to kormir's, so kormir/ddk based DLC wallets can use it. This layout
differs from the dlcspecs text: it has no top-level type prefix, and attestations have a `u16`
outcome count before the outcomes ([discussion](https://github.com/nostr-protocol/nips/pull/2394#issuecomment-7063097193)).
Clients must verify against the oracle key **inside** the DLC payload (draft rule);
`nostracle verify` does exactly the checks a client should do.

The oracle **never holds funds or a key inside a contract**. It commits to
nonces in advance and later signs the outcome. It cannot tell which contracts
use it.

### Events

- id: `<pair>-<unix maturity>`, e.g. `btcusd-1795190820`
- default schedules (`[[series]]`): **hourly, announced 2 days ahead** and
  **daily at 00:00 UTC, announced 90 days ahead** (for 30–90 day contracts).
  A maturity shared by both is one event.
- numeric, base 2, `num_digits` digits (default 20, max 1 048 575), unsigned
- unit `USD` / `EUR`, precision 0 (whole fiat units)
- price = median of up to eight feeds: Kraken, Bitstamp, Coinbase, Bitfinex and
  [DIA](https://www.diadata.org/) (BTC/USD only — DIA has no EUR feed, so it is skipped
  for EUR), plus [Delphi](https://github.com/illuminodes/delphi) (on-chain estimate),
  [PriceStr](https://github.com/hexquarter/pricestr) (signed median) and the p2pFiat
  order book, read from nostr. Quotes more than `max_deviation` from the median are dropped.
- at least `min_sources` (5) feeds must answer and `min_agreeing` (3) must agree, so two
  wrong feeds cannot set the price. If fewer answer, the event is not attested.
- Delphi, PriceStr and DIA quote USD only. For EUR they are cross-converted
  (`usd × eur-per-usd`) with the median EUR/USD rate of the direct FX feeds (the exchanges'
  EUR/USD pairs plus PriceStr's published rate) — but only when at least 3 FX feeds
  agree within 1% and their rate is within 1% of the exchanges' own BTC/EUR ÷ BTC/USD;
  otherwise the USD-only sources are skipped for EUR
- if no reliable price is available within `max_attest_delay_secs` after
  maturity, the event is **not** attested and contracts take their refund path

## 1-Prompt Setup with an AI Agent (Umbrel / Linux)

The fastest way to run a 24/7 Nostracle on an Umbrel (Raspberry Pi ARM64) or any Linux VPS is to paste this single prompt into Claude Code, Cursor, Codex, or Antigravity:

```text
Install and run https://github.com/p2pfiat/nostracle 24/7 with Docker on my Umbrel (umbrel@home.local) or Linux server. Ask me for my oracle name and optional Lightning address first, initialize the keypair, verify `nostracle status`, and print my npub1… so I can join the p2pFiat quorum.
```

*(Works out of the box with the included [`Dockerfile`](Dockerfile) and [`config.example.toml`](config.example.toml). Always back up `data/oracle.key`, `data/events.json` and `data/events.journal` together — see [Keys and backups](#operating-it) below.)*

<details>
<summary>📋 <strong>Full step-by-step AI Agent System Prompt (expand to copy)</strong></summary>

```markdown
You are a Bitcoin & Linux DevOps engineer. Set up a production 24/7 `nostracle` DLC price oracle (BTC/USD + BTC/EUR + live NIP-17 `sign_dispute` RPC signer for p2pFiat) on this machine using Docker Compose.

Before starting, ask me ONLY 3 short questions:
1. A display name for my Nostracle (e.g. `Nostracle-Amsterdam`)
2. Optional Lightning Address (`lud16`, e.g. `me@getalby.com`) to receive NIP-57 zaps (or leave blank for free public attestations)
3. Whether to run on this local Linux machine or over SSH on my Umbrel (e.g. `umbrel@home.local`)

Then perform these exact steps automatically:
1. Clone `https://github.com/p2pfiat/nostracle.git` into `~/nostracle` (or `git pull origin main` if it already exists).
2. Create `~/nostracle/data` and copy `config.example.toml` to `~/nostracle/config.toml`.
3. Configure `~/nostracle/config.toml`:
   - Set `[profile]` `name` (and `lud16` if provided).
   - Keep `pairs = ["USD", "EUR"]`, `min_sources = 5`, `min_agreeing = 3`, `max_deviation = 0.01`, and the `relays` list of `config.example.toml` unchanged (wallets only read the p2pFiat web app's relays, so a list that misses them hides the oracle).
   - Ensure `[nostr_feeds]` `enabled = true`.
4. Create `~/nostracle/docker-compose.yml` building from the local `Dockerfile` with:
   - `restart: unless-stopped`
   - Volumes mounting `./config.toml:/var/lib/nostracle/config.toml:ro` and `./data:/var/lib/nostracle/data`
   - Ensure `./data` is writable by the container's `nostracle` user (`chmod 777 ~/nostracle/data` or matching UID).
5. Build the Docker image (`sudo docker compose build`), initialize the oracle keypair & database ONCE if `~/nostracle/data/oracle.key` does not exist yet:
   `sudo docker compose run --rm nostracle init`
6. Start the oracle daemon (`sudo docker compose up -d`), wait 15 seconds, and verify:
   - `sudo docker compose exec nostracle nostracle -c config.toml pubkey`
   - `sudo docker compose exec nostracle nostracle -c config.toml status`
   - `sudo docker compose logs --tail=20`
7. Report back:
   - My Nostracle's **`npub1…`** (so I can share it with `@p2pfiat` to join the NIP-51 curated quorum!)
   - Confirmation that `status` is healthy and price feeds are working
   - A clear reminder to ALWAYS back up `data/oracle.key`, `data/events.json` and `data/events.journal` TOGETHER (never restore an older `events.json` with the same key).
```

</details>

## Usage

```sh
cp config.example.toml config.toml
cargo run -- price                    # check price sources, signs nothing
cargo run -- init                     # new key + event db in data/
cargo run -- pubkey
cargo run -- run --dry-run --once     # announce/attest locally, no relays
cargo run -- run                      # the real thing
cargo run -- status                   # health JSON, exit 1 if unhealthy
cargo run -- verify --since-secs 3600 # fetch own events from relays, verify like a client
```

### Publishing

- An event counts as published once `min_relay_acks` relays accepted it; until
  then it is retried every tick. Events maturing within ±2 days are re-sent to
  all relays every `rebroadcast_secs`. A relay that lacks an announcement
  that has not matured yet (it was added later, or refused it) is sent just that
  one; after a refusal it is left alone for 5 minutes, and that event for 6 hours.
- When fewer than `min_working_relays` (5) relays accept the oracle's events, it
  also publishes to relays from the fixed `backup_relays` list, in order, and
  updates its kind 10002 list. A backup that fails 3 sends in a row is dropped
  and may be tried again after an hour. Other people's relay lists are never used.
- Sends are paced (1 per second, 20 per tick): relay.damus.io bans clients that
  burst. A fresh start (~280 announcements) is fully published after ~7 minutes.

## Paid attestations (zaps)

With a `[pricing]` section, announcements stay public and free, and attestations
are sold. There is no node integration: the oracle only needs a Lightning address
(`profile.lud16`) on a provider that supports zaps (NIP-57).

| To buy | Zap | Comment |
|---|---|---|
| **One attestation** | the kind-88 announcement, at least `attestation_sats` | |
| **A custom event** (any maturity, attestation included) | the oracle's profile, at least `custom_event_sats` | `custom <USD\|EUR> <unix maturity>` |

A profile zap without such a comment is a tip.

1. The buyer's wallet signs a zap request and pays the invoice.
2. The Lightning address provider publishes a zap receipt (kind 9735).
3. The oracle checks the receipt: signed by its provider, invoice bound to the zap
   request by its description hash, amount matching, each payment hash counted once.
4. At maturity, the signed kind-89 event goes to the buyer in a **NIP-17 private
   message**. It is not published, unless `public_attestation_delay_secs` is set.

Messages to buyers are JSON with `type` = `paid`, `attestation` or `error`.
The zap request's `relays` tag must include relays the oracle reads.

```sh
cargo run -- buy --oracle <npub> --event-id btcusd-1798000000 --sats 100
cargo run -- buy --oracle <npub> --custom USD:1798000000 --sats 1000
```

`buy` prints the invoice to pay, waits for the delivery and verifies it.

Know the limits:

- **Refunds are manual.** Underpaid zaps and paid events that were missed are listed
  under `refunds_to_review` in `status`.
- **Zap receipts are public.** Anyone can see which pubkey bought which event, so
  buyers who care should use a throwaway key.
- **The provider is trusted** to publish honest receipts.
- **A buyer can share the attestation** after receiving it.
- If nobody buys an attestation, it is never released and contracts refund.

## On-Demand BIP-342 Dispute Signer (`sign_dispute` RPC & CLI)

For long-term Arkade DLCs (7d / 30d / 90d), contracts include a **Leaf 2 On-Demand Dispute Path** (`<csv> OP_CSV OP_DROP <O1> OP_CHECKSIG <O2> OP_CHECKSIGADD ... <k> OP_GREATERTHANOREQUAL`).

If a counterparty goes offline mid-term or BTC drops ≥ 50% before maturity, either party (or a keyless `ark-watchtower`) sends a `sign_dispute` request over encrypted **NIP-17 RPC** (`p2pfiat-rpc-req`, automatically handled during `nostracle run`) or locally via CLI:

```sh
cargo run -- sign-dispute --request dispute-request.json
```

Each Nostracle independently (`src/dispute.rs`):
1. Verifies the dispute fee (`fee_paid_sats >= min_fee_sats`), that `dispute_timestamp` is about now (at most 5 minutes ahead and 24 hours back, since it sets the accrued funding), and that the watchtower bounty is at most 1% of the pool (at least 1,000 sats), or the floor of exit design draft 6 (D9: up to 30,000 sats, but at most 5% of the pool).
2. Verifies **both** User and LP BIP-340 Schnorr signatures over the canonical 2-party **Contract Manifest** tagged hash (`p2pfiat/dispute-manifest/v1`), preventing address spoofing or contract terms forgery.
3. Deserializes the full unsigned Bitcoin transaction (`raw_tx_hex`) and enforces the exact spent VTXO outpoint and contract-bound User/LP payout `scriptPubKey`s (plus optional Watchtower bounty in `output[2]` and bounded L1 `miner_fee_sats` up to 5,000 sats).
4. Fetches the live median spot price (`BTC/USD` or `BTC/EUR`) and verifies that outputs match the fair pro-rata payout within a **±1% volatility band** with exact collateral conservation.
5. Independently recomputes the **BIP-342 Tapscript sighash** (`SIGHASH_DEFAULT`, leaf `0xc0`) and signs only that computed digest with its BIP-340 Schnorr key.
6. Enforces a crash-safe **1-signature-per-`vtxo_outpoint` lock** in `FileStorage`: retries for the exact same `sighash_hex` return the cached signature idempotently, while any attempt to obtain a second signature at a different price/timestamp for the same VTXO is rejected (eliminating free-option cherry-picking).

**Manifest v4** (`p2pfiat/dispute-manifest/v4`): each dispute leaf holds the key of the user or the LP next to the k oracle keys, so unlocking a contract always takes two of three parties: user and LP, user and oracles, or LP and oracles. The request must carry that party's signature on exactly this transaction and leaf (`party_sig_hex`); the LP's counts from the end of the term on. Contracts of v1 to v3 have leaves with oracle keys only.

Before its **first** signature for a coin (`src/chain.rs`) an oracle also requires, over the Esplora servers in `chain_urls`, that the coin is confirmed onchain with the manifest's amount and script, unspent and past the contract's delay, and that the transaction can be broadcast as it is (version 2, no lock time, the leaf's sequence, a relayable fee, no dust). Otherwise somebody could keep a signed payout as an option, or have one signed that never confirms, and block every other exit of that coin. When no server answers, it refuses; with `chain_urls = []` only the transaction is checked, and a v8 contract with a watchtower bounty is refused.

**Manifest v8** (`p2pfiat/dispute-manifest/v8`) adds `watchtower_bounty_sats`, `watchtower_bounty_script_hex`, `watchtower_fee_script_hex` and `watchtower_start_at` to v7. A dispute onchain must pay that bounty, in output 2 and half from each party, when the watchtower put the coin onchain at or after `watchtower_start_at`, and must not pay it otherwise. Both parties sign that time, shortly before the coin's batch expires on Arkade, so nobody has to trust the watchtower to wait. The proof is on the chain: the median time of the coin's block (a miner can date a block itself up to two hours ahead), and the child that paid the fee of the coin's transaction (through its anchor, in the same block) has an input of the watchtower's fee script. Offchain disputes pay no bounty.

**Manifest v9** (`p2pfiat/dispute-manifest/v9`) adds `long_exit_delay_secs` to v8: the long side cannot leave before `ends_at`, the short side can at any time. The long's offchain leaves open at `ends_at` (`CHECKLOCKTIMEVERIFY`) and its onchain leaves wait `long_exit_delay_secs`, the rest of the term when the coin was made. An oracle checks that the leaf says the same as the manifest, locks no slot before `ends_at` for the long (also not close to the coin's expiry, and not with the locks of its peers) and signs no leaf of the long before that time. The long's transaction differs from the short's in its lock, so after the term an oracle signs either one, provided that both parties get exactly the same amounts.

The bounty is not certain for the watchtower: anyone can spend the anchor, so a party can replace the watchtower's child with its own that pays a higher fee, and then no bounty is due. The coin is onchain all the same. The watchtower loses nothing on that last transaction, but it does not get back the fees of earlier steps when the coin needs several; a contract opened directly in a batch needs only one.

Every signature is also published as a Nostr event of kind 8881 (tag `x` = the outpoint; the content has the transaction, leaf and signature), so anyone can finish and broadcast the payout with k of them. `sign-dispute` on the command line does none of this: it signs what its operator gives it.

## Operating it

Deployment files: [`Dockerfile`](Dockerfile) (with a `status` healthcheck),
[`deploy/nostracle.service`](deploy/nostracle.service) (systemd),
[`deploy/backup.sh`](deploy/backup.sh) and [`deploy/healthcheck.sh`](deploy/healthcheck.sh) (cron).

- **Monitoring:** `nostracle status` reports a stale heartbeat, events overdue
  for attestation, attestations or near-term announcements not yet on enough
  relays, and missed events. `deploy/healthcheck.sh` turns that into an alert.
  A miss makes `status` unhealthy for an hour after its maturity; after that it
  stays listed in `missed` (for `archive_after_secs`) but no longer fails the check.
- **Missed events:** without a reliable price within `max_attest_delay_secs`, an
  event is marked MISSED and never attested; contracts on it refund. Avoid
  downtime around maturities (default daily series: 00:00 UTC).
- **Archive:** events are moved to `events.archive.jsonl` `archive_after_secs`
  after maturity, keeping `events.json` small.
- **Journal:** a save appends only what changed to `events.journal`, next to `events.json`. Once the
  journal is as large as `events.json`, the whole state goes to a new `events.json` and the journal
  starts empty. The two belong together: without its journal, or with that of another
  `events.json`, nothing starts.
- **Going back to a version before the journal:** such a version stops at the new `events.json`.
  Stop the oracle, run `nostracle export-db --out data/events-old.json`, remove `events.json` and
  `events.journal`, and rename the export to `events.json`. Never use an older copy instead.

> **Keys and backups.** Back up `oracle.key` once (offline), and `events.json`
> with `events.journal` often (`deploy/backup.sh`, e.g. every 10 minutes). Nonces are derived from the key
> and a counter stored in the db. Reusing a nonce for two different outcomes leaks
> the key. So:
> - `run` refuses to start without the db;
> - **after restoring an older db backup, run `nostracle bump-nonces --by N` before
>   starting**, with N larger than the nonces used since the backup (default
>   schedule: ~1 000 per day; `--by 100000` is plenty and harmless). Events announced
>   after the backup are re-announced with new nonces; contracts built on the lost
>   announcements will refund. Restore `events.json` and `events.journal` of the same moment,
>   and remove a journal that is not from the backup. If the backup has no journal,
>   `bump-nonces` accepts that; `run` does not before it.
> - **with the peer API on, also delete `events.alive` before starting on a restored
>   backup.** It says when this Nostracle was last up. Without it, the Nostracle first
>   reads what its peers decided on every contract, before it signs anything.

### Building on Windows ARM64

`secp256k1-sys` needs clang. VS Build Tools includes one:

```powershell
$env:PATH = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\Llvm\ARM64\bin;$env:PATH"
cargo build
```

## Built on

- [kormir](https://crates.io/crates/kormir): DLC oracle primitives and event encoding (kinds 88/89)
- [nostr-sdk](https://crates.io/crates/nostr-sdk)

## Roadmap

- [x] Long-dated daily series, relay quorum + rebroadcast, client-side verification, ops tooling
- [ ] Encrypted key file / remote signer
- [x] Paid attestations and custom events over zaps (NIP-57, NIP-17)
- [ ] Test with a real Lightning address and wallet
- [ ] Optional HTTP API compatible with kormir/ddk oracle clients
- [ ] More pairs, configurable sources, signed source quotes in a kind-30078 tick event
- [ ] k-of-n deployment guide (several independent nostracles)

## License

Licensed under the **Business Source License 1.1 (BSL 1.1)** — see [`LICENSE`](LICENSE). Non-commercial use, auditing, and free/testnet oracle operation are permitted; commercial production use requires a separate license from `p2pFiat`. Converts automatically to **AGPL-3.0** on `2030-11-26`.

Part of [p2pFiat](https://github.com/p2pfiat/p2pFiat): see its
`docs/ark-architecture.md` for how the oracle fits a fiat-stable balance on Ark.
