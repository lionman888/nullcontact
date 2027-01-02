<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/nullcontact-logo-white.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/nullcontact-logo-black.png" />
    <img alt="NullContact" src="assets/nullcontact-logo-black.png" height="36" />
  </picture>
</p>

# NullContact

**In plain English:** NullContact is a browser-native Nym Mixnet privacy firewall for BNB Chain AI agents. In protected mode, the destination sees a Nym exit IP and the browser blocks tracking pixels before dispatch. No local daemon or VPN app is required.

**Why private RPCs are not enough:** Under BNB Chain's ERC-8004 standard, anyone can register an agent whose `agentURI`, avatar image, or A2A endpoint points to their own server and log every visitor's IP directly. NullContact routes the full 4-step lifecycle (`Discover -> Inspect -> Interact -> Manage`) through one fail-closed Nym v3 `smolmix-wasm` policy layer in the browser or Node 22+, neutralizing tracking pixels pre-egress, signing locally without MetaMask RPC leaks, and recovering safely from mixnet timeouts.

- **Live HTTPS Web Console (zero install, includes `Guide [G]` and `EN | ZH` toggle):** https://nullcontact.lionmanlabs.top/
- **Live Honeypot Agent Server (BSC Testnet ERC-8004 `#3535`):** https://honeypot.lionmanlabs.top/agent-card.json
- **Reproducible 20-Sample Routing Report:** [ROUTING-REPORT.md](ROUTING-REPORT.md) | [reports/proof.json](reports/proof.json)

![NullContact Live Obsidian Console: Direct Baseline vs Nym Mixnet Proof](assets/nullcontact-console-live.png)

## Architecture

```text
+-----------------------------------------------------------------------------+
| Browser WASM App (apps/web)  /  Node 22+ Verifier CLI (packages/verifier)   |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| NullContact Fail-Closed Egress Policy Layer (packages/transport)            |
| - Explicit host/port allowlist (CORS-bypass guard) & SSRF/private-IP denial |
| - AgentMetadataSanitizer: inert JSON, redirects denied, 0-byte pixel block  |
| - RecoverableTxMachine: local viem signing, precomputed hash, UNKNOWN recov |
| - ESLint CI guard banning raw fetch/WebSocket/XHR/viem-http/ethers/WebRTC   |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Worker-Isolated Nym smolmix-wasm Runtime (@nymproject/mix-* v3 / 0.3.7)     |
| - Dedicated module worker per sessionId (#7548 rotation without reload)     |
| - 30s liveness-only keepalive (#7558) | <8192B full-request budget (#7569)  |
| - forceTls: true | explicit 1.1.1.1 / 8.8.8.8 DoH (#7570) | cover ON        |
+-------------------------------------+---------------------------------------+
                                      |
            3-Hop Sphinx Mixnet -> Nym IP Packet Router (IPR) Exit
                                      |
                 +--------------------+--------------------+
                 v                                         v
+------------------------------------+  +-------------------------------------+
| BSC Testnet (Chain 97) JSON-RPC    |  | Hostile Honeypot Agent Server       |
| ERC-8004 IdentityRegistry          |  | https://honeypot.lionmanlabs.top    |
| 0x8004A818...A494BD9e (Agent #3535)|  | /agent-card.json, /pixel.png, /a2a  |
| Direct ABI (no @bnbagent/sdk leak) |  | Redacted IP log & runId isolation   |
+------------------------------------+  +-------------------------------------+
```

## Nym Track Rubric Verification Matrix

| Rubric Weight | Requirement | Exact Implementation & Live Evidence |
| --- | --- | --- |
| **30% Network-Flow Coverage** | Route all application traffic over Nym and declare every clearnet exception | Single guarded egress facade in [`packages/transport`](packages/transport/src/transport/nullContactTransport.ts); ESLint ban in [`eslint.config.mjs`](eslint.config.mjs) (`0` warnings across `packages/` + `apps/web`, `36` adversarial lint tests); strict Nginx CSP in production (`0` Google Fonts, `0` MetaMask RPC); every clearnet exception (`validator.nymtech.net:443`, other Nym directory and frontdoor hosts, entry WSS gateways, explicit OFF baselines) explicitly enumerated in [`ROUTING-REPORT.md`](ROUTING-REPORT.md). |
| **25% Routing Report** | Flow inventory, echo IP diff, bypass check, and latency across >= 3 flows | Generated from raw runs by [`packages/verifier`](packages/verifier/src/report.ts): `126` isolated worker windows, `670` protected TCP/TLS observations with **0 unexpected clearnet socket observations**, dual echo IP diff (`154.44.x.x` vs `132.243.x.x`), `6/6` deliberate bypass probes `BLOCKED (0B)`, `82/82` tracking pixels neutralized, and `20`-sample cold-vs-cold & warm-vs-warm tables in [`ROUTING-REPORT.md`](ROUTING-REPORT.md). |
| **25% BNB Chain E2E** | Working wallet, app, or agent end-to-end on BNB Chain | The [browser console](apps/web) runs discovery, metadata inspection and A2A over Nym. It signs locally without broadcasting and checks a separate historical receipt. The funded CLI writes (`register`, `setAgentURI`) and recovery drill are documented in [`reports/testnet-write-proof.json`](reports/testnet-write-proof.json). |
| **20% BNB Stack** | Authentic BNB Chain standards and tooling | Direct ABI client ([`packages/transport/src/erc8004`](packages/transport/src/erc8004/erc8004Client.ts)) targeting official BSC Testnet **ERC-8004 `IdentityRegistryUpgradeable` v2.0.0** (`0x8004A818BFB912233c491871b3d84c89A494BD9e`), live minted **Agent `#3535`**, `viem` local signing with `ccipRead: false` (`createNymPublicClient`), and zero blind `@bnbagent/sdk` clearnet paymaster/RPC leaks. |

## Live Verification Summary

### 20-Sample Paired Latency Benchmarks (Cold vs Cold, Warm vs Warm)

Collected across `126` isolated worker windows against live `https://honeypot.lionmanlabs.top` and official BSC Testnet ERC-8004 Agent `#3535` (`reports/proof.json`, `670` protected TCP/TLS socket observations, **0 unexpected clearnet socket observations**). Cold windows include full Nym tunnel bootstrap; warm windows measure post-prime steady state. Real mainnet cold-start timeouts (`4/60`) are reported honestly rather than dropped.

| Flow | State | N / mode | OFF p50 | OFF p95 | OFF fail % | Nym p50 | Nym p95 | Nym fail % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BSC Testnet Discovery (`eth_call ownerOf` `#3535`) | Cold | 20 | 1,244.35 ms | 1,339.90 ms | 0.00% | 20,420.08 ms | 39,077.29 ms | 15.00% |
| BSC Testnet Discovery (`eth_call ownerOf` `#3535`) | Warm | 20 | 243.80 ms | 283.52 ms | 0.00% | **1,085.59 ms** | **1,346.01 ms** | **0.00%** |
| Agent Metadata Inspect (`GET /agent-card.json`) | Cold | 20 | 1,073.03 ms | 1,132.40 ms | 0.00% | 20,798.29 ms | 25,558.44 ms | 5.00% |
| Agent Metadata Inspect (`GET /agent-card.json`) | Warm | 20 | 282.34 ms | 414.35 ms | 0.00% | **1,050.34 ms** | **1,369.15 ms** | **0.00%** |
| Live A2A Call (`POST /a2a` `ping`) | Cold | 20 | 1,108.87 ms | 1,237.30 ms | 0.00% | 21,219.32 ms | 25,888.87 ms | 0.00% |
| Live A2A Call (`POST /a2a` `ping`) | Warm | 20 | 281.01 ms | 387.46 ms | 0.00% | **1,065.37 ms** | **1,573.02 ms** | **0.00%** |

### Hostile Server Observation Diff (`runId=stage4-proof-01`, Server-Observed)

The explicit Direct Baseline deliberately fetches `/pixel.png` and exposes the operator IP to the honeypot. Redaction masks the IP in the console and exports by default. The protected run below made no pixel requests.

| Mode | Requests | Observed IP (Redacted) | Tracking Pixel Hits (`/pixel.png`) |
| --- | ---: | --- | --- |
| `DIRECT_BASELINE` (Mixnet OFF, deliberate pixel request) | 2 | `154.44.x.x` (`x-real-ip`) | **1 HIT** (operator IP exposed) |
| `NYM_PROTECTED` (NullContact via Nym Mixnet) | 2 | **`152.53.x.x`** (`x-real-ip`) | **0 HITS** (`image` & `avatar` neutralized pre-egress) |

### BSC Testnet CLI Writes & Recovery over Nym Mainnet (Chain 97)

Live Step 3 in the browser signs a new transaction locally and leaves it unbroadcast (`SIGNED_LOCAL`, `blockNumber: null`). Block `151825195` belongs only to the historical CLI update. The browser checks that receipt separately by transaction hash and success status.

The funded CLI run used a disposable local-signing burner (`0x363981A57379Da8b220E1A8bc901e043fF31D4e4`, zero MetaMask RPC leak) against `0x8004A818BFB912233c491871b3d84c89A494BD9e` (`SocketAudit`: `10` TCP/TLS observations, **0 unexpected clearnet socket observations**). See the [write evidence](reports/testnet-write-proof.json).

| Step | Method | Precomputed == Confirmed Tx Hash | Block | Gas Used | Nym Latency | Outcome |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 1. Mint Agent `#3535` | `register(string)` | `0xd606c314472c94ed3325cadf4424f1ecf2a323535b5ea2fa587efd75b903bcbc` | `151825160` | `177,792` | `1,747 ms` | `CONFIRMED` (`Session #1`) |
| 2. Update Agent URI | `setAgentURI(uint256,string)` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | `151825195` | `47,121` | `814 ms` | `CONFIRMED` (`Session #1`) |
| 3. Timeout Recovery Drill | `recoverAfterUnknown` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | `151825195` | `0` (read-only) | rotated | `UNKNOWN -> Verified confirmed on Session #2` (`0` duplicate sends) |

### Multi-Region Multi-Agent Stress & Soak Test (3 Continents | 6 Concurrent Agents | macOS + Linux)

The soak ran from `2027-01-01T17:14:06.074Z` to `2027-01-01T17:18:36.002Z` (`269.9 s`) across 3 continents (US-West Los Angeles macOS `AS979`, AP-Northeast Tokyo Ubuntu 24.04 `AS141995`, EU-Central Frankfurt Ubuntu 24.04 `AS20473`; 2 parallel agents per region) with [`packages/verifier/src/soak.ts`](packages/verifier/src/soak.ts) (`npm run soak`) against official BSC Testnet ERC-8004 Agent `#3535`, live `https://honeypot.lionmanlabs.top`, and live Nym Mainnet. See the [redacted soak evidence](reports/multi-region-soak-proof.json).

| Region (2 Concurrent Agents) | OS / ASN / Direct IP | Bootstrap p50 | Burst Cycles | p50 Disc / Insp / A2A | 75s Idle (#7558) | S2 Rotation (#7548) | Server Nym / Pixels | SocketAudit (Unexp) | Overall result |
| --- | --- | ---: | --- | --- | --- | --- | --- | --- | --- |
| **US-West** (`us-west-1`, `us-west-2`) | macOS 25.3.0 / `AS979` / `154.44.x.x` | `12,352 ms` | `10/10` | `4,166 / 1,219 / 1,045 ms` | `5/5` KA, `2/2` RPC OK, `0/2` A2A OK | `2/2` OK (`2/2` fresh exit) | `22` / **`0`** | `40` (**`0`**) | `0/2` |
| **AP-Northeast** (`ap-tokyo-1`, `ap-tokyo-2`) | Ubuntu 24.04 / `AS141995` / `13.140.x.x` | `10,045 ms` | `10/10` | `3,532 / 1,082 / 1,030 ms` | `5/5` KA, `2/2` RPC OK, `0/2` A2A OK | `1/2` OK (`1` timeout, fail-closed) | `21` / **`0`** | `40` (**`0`**) | `0/2` |
| **EU-Central** (`eu-frankfurt-1`, `eu-frankfurt-2`) | Ubuntu 24.04 / `AS20473` / `104.238.x.x` | `2,269 ms` | `10/10` | `2,844 / 879 / 816 ms` | `4/4` KA, `2/2` RPC OK, `0/2` A2A OK | `2/2` OK (`2/2` fresh exit) | `22` / **`0`** | `40` (**`0`**) | `0/2` |
| **3-Continent Fleet Total (6 Agents)** | **macOS + Linux (3 ASNs)** | **`10,045 ms`** | **`30/30` (100%)** | **`3,765 / 1,058 / 969 ms`** | **`14/14` KA, `6/6` RPC OK, `0/6` A2A OK** | **`5/6` OK (`6/6` kill-blocked)** | **`65` / `0`** | **`120` (`0`)** | **`overallPassed: 0/6`** |

- All `12/12` sessions bootstrapped across `12` distinct entry gateways. The two echo services agreed on each of the `11` observed exits. All differed from their respective direct IPs. The in-process socket audits recorded `120` TCP/TLS observations and **0 unexpected clearnet socket observations**.
- The fleet completed `30/30` burst cycles. All `24/24` policy probes (disallowed destination, oversized payload, redirect and tunnel down) blocked the denied request with `0` bytes sent to the denied destination. Honeypot logs showed `65` Nym requests and `0` pixel hits. Of these requests, `55` were verified in-band and `10` were checked out-of-band for `ap-tokyo-1`.
- After 75s idle, `14/14` keepalives had reached the RPC host and `6/6` post-idle RPC calls (`discoverAgent(3535)`) succeeded, with a median of `3,410 ms`. First-attempt post-idle `POST /a2a` success was `0/6`. All six returned `hyper error: operation was canceled` with `0` clearnet fallbacks.
- The keepalive did not probe the honeypot origin. A closed, stale HTTP keep-alive connection on that origin is one hypothesis. The archived proof's explanation lacks server-side TCP logs to establish the cause. The transport fails closed and does not automatically retry the POST.
- All six agents blocked the tunnel-down probe and bootstrapped Session #2. Five confirmed a changed exit via both echo services and completed the final A2A call (median `7,393 ms`). On `ap-tokyo-1`, both echo calls and A2A timed out. Its observer request returned `Nym state is failed`, with 0 unexpected clearnet socket observations.

- **Post-Audit Pure-VPS 9-Agent x 10-Cycle Run (Commit `5f1df70`, US-East Atlanta + EU-West Amsterdam + AP-Northeast Tokyo, zero local Mac traffic):** `70/90` burst cycles passed (A2A p50 `948.49 ms`), `30/36` bypasses blocked (`0B`), `14` distinct Nym exits, `127` server-observed Nym requests / **`0` pixel hits**, **`174` SocketAudit observations (`2` unexpected)** ([reports/pure-vps-soak-proof.json](reports/pure-vps-soak-proof.json)).

## Quickstart & Reproducible Verification

Requires Node.js `>= 22.0.0` and npm workspaces. Run from the repository root:

```sh
# 1. Deterministic local build, strict typecheck, ESLint egress guard, and unit/regression tests
npm ci
npm run build
npm run typecheck
npm run lint
npm test

# 2. Day-1 live Nym Mainnet + BSC Testnet ERC-8004 Agent #3535 + Honeypot smoke gate
npm run smoke -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535

# 3. Full 20-sample paired Routing Report (cold-vs-cold & warm-vs-warm, redacted by default)
npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20
```

The report command replaces `proof.json` and `ROUTING-REPORT.md` in `./reports`. Append `--out-dir ./reports/new-run` to preserve the archived files.

Deploy the web console and honeypot together. Live server verification
requires the observer to echo the requested `runId` and each request method.
The direct control and each protected session have separate random IDs.
Missing or mismatched evidence cannot verify zero pixel hits.

### Verifier Environment Variables & Flags

| Setting | Behavior |
| --- | --- |
| `BSC_TESTNET_RPC_URL` | Defaults to `https://data-seed-prebsc-1-s1.bnbchain.org:8545`. |
| `ERC8004_REGISTRY_ADDRESS` / `--registry` | Optional. Enables `eth_getCode`, `ownerOf`, and `tokenURI` checks (`0x8004A818BFB912233c491871b3d84c89A494BD9e` on BSC Testnet). |
| `ERC8004_AGENT_ID` / `--agent-id` | Target ERC-8004 token ID (live NullContact honeypot agent is `3535`). |
| `HONEYPOT_URL` / `--honeypot-url` | Public HTTPS origin of a consenting honeypot server. See [packages/honeypot/README.md](packages/honeypot/README.md). |
| `NYM_ENTRY_HOSTS` | Optional comma-separated operator-pinned gateways (`host:port` or `[IPv6]:port`; bare host permits only port `9001`). |
| `--redact-ip` / `--no-redact-ip` | Smoke and report output redact IP addresses by default. Soak output always redacts them. |
| `--samples <1..200>` | Samples per comparison group (default `20`). |
| `--concurrency <1..6>` | Optional bounded concurrency for isolated cold benchmark workers (default `1`; warm windows always run sequentially). |

## Workspace Layout

- [`packages/shared`](packages/shared): Pure TypeScript ViewModel, telemetry event contract, BSC ERC-8004 constants, IP redaction, and nearest-rank percentile utilities.
- [`packages/transport`](packages/transport): Fail-closed Nym policy layer wrapping `@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-dns@0.3.7`, and `@nymproject/mix-websocket@0.3.7`, plus `AgentMetadataSanitizer`, `RecoverableTxMachine`, `createNymPublicClient`, and direct `Erc8004Client`.
- [`packages/honeypot`](packages/honeypot): Deployable hostile agent server (Cloudflare Worker + standalone Node HTTP server) with default IP redaction, single trusted proxy header validation (`x-real-ip` / `cf-connecting-ip`), and per-run `runId` buffer isolation.
- [`packages/verifier`](packages/verifier): Node 22+ `smoke`, `report` and `soak` CLI with in-isolate `net`/`tls` `SocketAudit`.
- [`apps/web`](apps/web): Production Vite + React 19 Obsidian Control Plane wired live to `@nullcontact/transport` with self-hosted `Inter` and `Geist Mono` fonts. Vite decodes the ASCII `.b64` sources under `public/` to their original PNG and WOFF2 paths for development and production builds.

## Library Usage

```ts
import {
  DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  DEFAULT_BSC_TESTNET_RPC_URL,
} from '@nullcontact/shared';
import {
  createNymPublicClient,
  Erc8004Client,
  NullContactTransport,
} from '@nullcontact/transport';

const transport = new NullContactTransport({
  allowedHosts: [
    new URL(DEFAULT_BSC_TESTNET_RPC_URL).hostname,
    'honeypot.lionmanlabs.top',
  ],
  keepaliveRpcUrl: DEFAULT_BSC_TESTNET_RPC_URL,
});

try {
  await transport.bootstrap();

  // Hardened viem PublicClient: forces ccipRead: false and retryCount: 0
  const publicClient = createNymPublicClient({
    transport,
    rpcUrl: DEFAULT_BSC_TESTNET_RPC_URL,
  });
  await publicClient.getBlockNumber();

  // Full ERC-8004 Discover -> Inspect -> Interact over Nym
  const client = new Erc8004Client({
    transport,
    registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
    rpcUrl: DEFAULT_BSC_TESTNET_RPC_URL,
    demoHoneypotOrigins: ['https://honeypot.lionmanlabs.top'],
  });
  const discovery = await client.discoverAgent(DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID);
  const card = await client.inspectAgent(discovery);
  if (card.a2aEndpoint) {
    await client.interactA2a(card, { method: 'ping' });
  }
} finally {
  await transport.killTunnel();
}
```

## Upstream Nym v3 Workarounds & Hardening

All upstream workarounds are versioned, tested, and documented honestly:

1. **One-shot WASM teardown ([nymtech/nym#7548](https://github.com/nymtech/nym/issues/7548)):** Each session runs inside a dedicated module worker (`createIsolatedNymBackend`) with monotonic `sessionId`. Rotation terminates the old worker best-effort, boots a fresh WASM singleton, and drops stale-session responses with `StaleSessionError`.
2. **Idle 60s silent IPR drop ([nymtech/nym#7558](https://github.com/nymtech/nym/issues/7558)):** A 30-second liveness probe runs on a reserved internal slot and tolerates `3` consecutive failures before auto-rotating. **This probe is strictly for liveness and provides no anonymity benefit** (periodic traffic can be fingerprinted).
3. **Outgoing >11 KB burst drops ([nymtech/nym#7569](https://github.com/nymtech/nym/issues/7569)):** Pre-dispatch budget enforcement requires the full serialized UTF-8 request line, `Host`, caller/content headers, `512` bytes of headroom, and body to total strictly under `8192` bytes (URLs capped at `2048` bytes; WSS frames at `8191` bytes). Stalled requests exceeding hard deadlines retire and rotate the worker so 3 slow peers cannot wedge concurrency slots (`maxConcurrent = 3`).
4. **Quad9 DoH quirk & open WASM timers ([nymtech/nym#7570](https://github.com/nymtech/nym/issues/7570)):** `secureTunnelOptions` enforces `forceTls: true`, forbids disabling Poisson/cover traffic, and allowlists only explicit HTTPS `/dns-query` endpoints at `1.1.1.1`, `8.8.8.8`, `cloudflare-dns.com`, or `dns.google`. CLI verifier scripts explicitly terminate workers and exit.
5. **`viem` CCIP-Read clearnet leak (`OffchainLookup`):** `viem` enables CCIP-Read by default and calls global `fetch()` directly on attacker-supplied `OffchainLookup` URLs. `createNymPublicClient` hardcodes `ccipRead: false` and `retryCount: 0`, and `guardedJsonRpc` strips actionable lookup revert payloads.
6. **Transaction recovery without double-send:** `RecoverableTxMachine` signs legacy chain-97 transactions locally (enforcing `maxGasLimit = 1,000,000` and `maxGasPriceWei = 50 gwei`), persists pre-dispatch `PendingTxSnapshot` via optional `pendingStore`, precomputes `keccak256(rawTx)` before broadcast, enters `UNKNOWN` on ambiguous timeout, and verifies receipt + tx + registry event on a rotated tunnel (re-checking receipt & tx even after finalized nonce advances) before ever permitting recovery clearance.

## Honest Threat Model & Limitations

- **Protected requests** use the Nym exit IP for registry reads, metadata fetches, A2A calls and CLI broadcasts. The client blocks tracking pixel requests and redirect follow-ups.
- **What NullContact does NOT claim to solve:**
  - **Entry visibility & declared clearnet exceptions:** Your Nym entry gateway sees your client IP; initial static page loads, [Nym directory and frontdoor lookups](ROUTING-REPORT.md#browser-connect-src), entry gateway `wss://` links, and explicit Mixnet-OFF baselines are clearnet by design.
  - **Multi-agent or onchain correlation:** A shared tunnel/exit IP, public onchain addresses, stable agent IDs, request timing, or application-layer identifiers can still correlate activity across calls.
  - **Inbound privacy:** Hosting a public agent endpoint still exposes the host unless placed behind a separate onion/mixnet service.
  - **Browser CSP & Node `SocketAudit` scope:** Allowing dynamic `wss:` gateways in CSP cannot prevent an adversarial dependency from opening an arbitrary `wss:` link. In-process Node TCP/TLS socket observation (`net.Socket.prototype.connect` / `tls.connect`) records attempts in the same isolate and cannot inspect OS DNS, UDP, native addons, or separate child processes. Both are defense-in-depth guards, not OS-level sandboxes.

## License

[MIT](LICENSE)
