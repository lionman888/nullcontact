<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/nullcontact-logo-white.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/nullcontact-logo-black.png" />
    <img alt="NullContact" src="assets/nullcontact-logo-black.png" height="36" />
  </picture>
</p>

# NullContact

A private RPC hides only part of an ERC-8004 lookup. The agent can still see your IP when you open its profile, load an image or call its endpoint directly. NullContact routes application requests through Nym, treats metadata as inert JSON and blocks automatic asset fetches. It runs in a browser or Node without a local VPN daemon.

[Web console](https://nullcontact.lionmanlabs.top/) | [Honeypot agent card](https://honeypot.lionmanlabs.top/agent-card.json) | [Routing report](ROUTING-REPORT.md) | [Offline evidence checks](#quickstart)

Opening either website contacts its host directly. In the current source, press `1` for Nym-only discovery. The full live demo (`D`) includes an opt-in direct comparison that exposes your IP to the honeypot. Hosted deployments may differ from this checkout.

## Nym Track Rubric Verification Matrix

| Rubric | Implementation | Evidence and scope |
| --- | --- | --- |
| 30% Network-flow coverage | [Guarded transport](packages/transport/src/transport/nullContactTransport.ts) and [egress lint rules](eslint.config.mjs) | [Inventory and exceptions](ROUTING-REPORT.md) distinguish baseline, SDK and application traffic. |
| 25% Routing report | [Verifier](packages/verifier/src/report.ts) measures three paired flows | [Archived benchmark](reports/proof.json) includes local socket hooks, two echoes and four measured failures. |
| 25% BNB Chain end-to-end | [Browser console](apps/web/src/App.tsx) discovers, inspects, interacts and signs locally | [Historical writes](reports/testnet-write-proof.json) are separate from browser signing and read-only receipt checks. |
| 20% BNB stack | [ERC-8004 ABI client](packages/transport/src/erc8004/erc8004Client.ts) and viem | BSC Testnet registry `0x8004A818BFB912233c491871b3d84c89A494BD9e`, agent `#3535`, chain 97. |

## Pure-VPS verification - 9 agents, 3 continents, commit `5f1df70`

The fleet failed its full acceptance criteria (`overallPassed: 0/9`). No unexpected target named a protected RPC, honeypot or echo host. Two bootstrap observations remain unexplained. The strict socket audit failed that session.

[Archived measurements](reports/pure-vps-soak-proof.json) | [Recomputed denominators and per-agent results](reports/PROOF-INTERPRETATION.md)

Nine concurrent agents on public-cloud Linux VPS hosts in Tokyo, Amsterdam and Atlanta attempted ten cycles each (90 attempted cycles). The campaign envelope was `327.0 s` on 2027-01-02, 09:53:58 to 09:59:25 UTC. The span from the first agent start to the last finish was `267.426 s`.

| Dimension | Criterion | Result |
| --- | --- | --- |
| Privacy and leak protection | Protected destinations named among unexpected observations | 0 across 174 TCP/TLS observations |
| | Unexpected bootstrap observations | 2/174, both on `ap-tokyo-3` in Session #2 |
| | Strict socket audits passed | 17/18 sessions, 8/9 agents |
| | Tunnel-down probes blocked | 9/9 |
| | Tracking pixels | 0 observed hits across 127 server-observed Nym requests |
| Observer coverage | Agents with an archived observer response | 7/9 responses, 6/9 server-verified zero-pixel card fetches |
| | Successful burst cycles with server coverage | 60/70 |
| Availability on Nym Mainnet | Bootstrap | 17/18 sessions, 17 distinct entry gateways, 14 exit fingerprints |
| | Burst completion | 70/90 (77.78%) |
| | Policy probes including tunnel down | 30/36 verified blocked, 6 unavailable |
| | Post-75s-idle RPC / first A2A | 7/9 RPC, 0/9 A2A, 16 keepalives routed |
| | Strict `#7548` fresh-worker rotations | 6/9 |
| | All criteria met | 0/9 |

**Tokyo.** Session #2 on `ap-tokyo-3` recorded a gateway selection error, `Connection closed normally`, 0 verified gateways, 2 unexpected observations naming `nym-exit.nl-2.silentriver.foo:9001` and 0 routed application events. A likely explanation is that the handshake ended before JSON directory verification completed. No individual socket records, directory timestamps or handshake sequence survive. TCP and TLS hooks can count one connection twice. The peer identity remains unverified.

**Observer coverage.** The seven agents completing every burst and the seven returning observer evidence overlap on six agents. Only 6/9 agents have server-verified zero-pixel card fetches (60 `GET /agent-card.json` requests, 0 pixel hits). They supplied 6 x 21 = 126 requests. One agent (1/9), `us-atlanta-3`, added only one Session #2 A2A request and no card fetch. The 127 requests comprise 60 metadata and 67 A2A requests. The archive's `zeroPixelVerifiedAgents: 7` includes the A2A-only agent. Session #2 failures left `ap-tokyo-3` (10/10 burst) and `us-atlanta-1` without observer results (2/9). Their pixel counts are unknown.

**Atlanta.** Across `us-atlanta-1` and `us-atlanta-3`, the 20 unsuccessful cycles split into 2 `operation timed out`, 2 `Nym state is failed` and 16 immediate `Tunnel is FAILED` rejections. Each agent recorded 8 unverified Session #1 events and 0 unexpected socket observations. There are no per-cycle byte counts. Six policy probes returned `ERROR` because the tunnel had failed. Their historical zero fields establish no dispatch outcome.

## Stage 10 rerun - first attempts and recovery

The [separate 2027-01-02 rerun](reports/stage10/RESULTS.md) used three agents per Linux VPS in Tokyo, Amsterdam and Atlanta. After 75 seconds idle, RPC succeeded on 9/9 but **A2A still failed on the first attempt on all nine agents**. Each recorded `hyper error: operation was canceled`. A single same-session Nym retry returned HTTP 200 on 9/9. Full acceptance was **0/9 without idle retries, 9/9 with the retry allowed**. The earlier `5f1df70` result remains `overallPassed: 0/9`.

- Availability was 90/90 burst cycles, 36/36 verified blocks including 9/9 tunnel-down probes and 9/9 strict rotations.
- All 18 sessions passed strict audit with 0 unexpected observations out of 186. The nine observer responses covered 90 cards and 108 A2A requests with 0 observed pixel hits.
- In a separate Atlanta control, the first POST succeeded after 30 and 60 seconds and needed a retry after 75 and 90 seconds. One sample per duration and no server TCP capture leave the cause unresolved.

The CLI rerun measures transport behavior. The [browser regression tests](apps/web/test/controller.test.ts) independently check isolation of the direct run ID and retention of negative evidence.

## Archived measurements

### Paired latency benchmark

The [workstation benchmark](reports/proof.json) recorded `MEASURED_WITH_FAILURES`. Its 63 direct + 63 Nym windows and 1 separate gate produced 660 benchmark + 10 gate = 670 protected TCP/TLS observations, with 0 unexpected. All 670 local `remoteAddress` values across 63 hostnames are masked as `198.18.x.x`, consistent with proxy/TUN addressing. The workstation configuration and remote-peer attribution are unverified. The three-continent Linux VPS campaign supplies separate socket evidence.

| Evidence | Accounting |
| --- | --- |
| Live events, including local policy decisions | 130 routed + 125 deliberate OFF + 87 blocked + 5 unverified = 347 events (historical `totalRequests`) |
| Unverified | 4 Nym cold timeouts plus 1 discarded keepalive result |
| Bypass probes | 5 live probes + 1 in-memory redirect fixture, all blocked |
| Pixel fields | 82 local decisions across 41 protected card inspections, including gate and warm prime |
| Successful Nym cold samples | 17/19/20 for discovery, inspection and interaction respectively, each out of 20 |

Latency uses nearest-rank p50 and p95 over successes only. Failure rates include all attempts. Cold includes bootstrap for Nym. Warm follows one untimed prime. Four cold windows overlapped in the archive. The command below is a fresh measurement with `--concurrency 1`. The original CLI flags were not archived.

| Flow | State | N / mode | OFF p50 | OFF p95 | OFF fail % | Nym p50 | Nym p95 | Nym fail % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BSC Testnet Discovery (`eth_call ownerOf` `#3535`) | Cold | 20 | 1,244.35 ms | 1,339.90 ms | 0.00% | 20,420.08 ms | 39,077.29 ms | 15.00% |
| BSC Testnet Discovery (`eth_call ownerOf` `#3535`) | Warm | 20 | 243.80 ms | 283.52 ms | 0.00% | **1,085.59 ms** | **1,346.01 ms** | **0.00%** |
| Agent Metadata Inspect (`GET /agent-card.json`) | Cold | 20 | 1,073.03 ms | 1,132.40 ms | 0.00% | 20,798.29 ms | 25,558.44 ms | 5.00% |
| Agent Metadata Inspect (`GET /agent-card.json`) | Warm | 20 | 282.34 ms | 414.35 ms | 0.00% | **1,050.34 ms** | **1,369.15 ms** | **0.00%** |
| A2A-style ping (`POST /a2a`) | Cold | 20 | 1,108.87 ms | 1,237.30 ms | 0.00% | 21,219.32 ms | 25,888.87 ms | 0.00% |
| A2A-style ping (`POST /a2a`) | Warm | 20 | 281.01 ms | 387.46 ms | 0.00% | **1,065.37 ms** | **1,573.02 ms** | **0.00%** |

### Historical hostile-server comparison

The [four server rows](reports/hostile-server-diff.json) share `runId=stage4-proof-01`, allowing correlation in this historical experiment. Mode is a caller claim. The observer recorded the direct card and pixel, and the protected card and A2A request. This comparison is separate from the benchmark and soak runs.

| Caller-claimed mode | Requests | Observed IP (Redacted) | Tracking Pixel Hits (`/pixel.png`) |
| --- | ---: | --- | --- |
| `DIRECT_BASELINE` (Mixnet OFF, deliberate pixel request) | 2 | `154.44.x.x` (`x-real-ip`) | **1 HIT** (operator IP exposed) |
| `NYM_PROTECTED` (NullContact via Nym Mixnet) | 2 | **`152.53.x.x`** (`x-real-ip`) | **0 HITS** (`image` & `avatar` neutralized pre-egress) |

### Historical BSC Testnet writes and recovery drill (chain 97)

The [funded run](reports/testnet-write-proof.json) used a disposable signer and registry `0x8004A818BFB912233c491871b3d84c89A494BD9e`. The funded write runner is absent from the submitted read-only verifier CLI. Session #1 recorded 10 TCP/TLS observations and 0 unexpected. No Session #2 socket audit or separate receipt-hash field is archived.

| Operation | Method | Precomputed hash | Block | Gas used | Broadcast response latency |
| --- | --- | --- | ---: | ---: | ---: |
| Mint agent #3535 | `register(string)` | `0xd606c314472c94ed3325cadf4424f1ecf2a323535b5ea2fa587efd75b903bcbc` | 151825160 | 177792 | 1747 ms |
| Update URI | `setAgentURI(uint256,string)` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | 47121 | 814 ms |
| UNKNOWN recovery drill using previously confirmed transaction | Session #2 lookup | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | n/a | no broadcast |

The drill used an injected recovery scenario. The archive records a second confirmation and zero duplicate sends. It contains no observed timeout or `UNKNOWN` state transition. Browser Step 3 signs locally, leaves the new transaction unbroadcast and separately checks the historical update receipt. `npm run verify:proof` checks archive consistency offline. `npm run verify:receipts` performs read-only chain ID and receipt lookups through Nym for both hashes, checking success, hash, sender, registry, block and gas.

### Earlier six-agent soak - macOS and Linux

The [2027-01-01 multi-region run](reports/multi-region-soak-proof.json) paired two agents per region in Los Angeles on macOS (Darwin 25.3.0), Tokyo and Frankfurt on Linux (kernel 6.8.0-155-generic). All 12 sessions bootstrapped. The campaign recorded 30/30 burst cycles, 24/24 blocked probes, 0 unexpected in 120 socket observations, 5/6 strict rotations and `overallPassed: 0/6`. In-band evidence covered 55 requests on five agents. A separate out-of-band summary for `ap-tokyo-1` adds 10 requests, for 65 total with 0 observed pixel hits.

**Erratum on idle behavior.** The six-agent archive attributes cancellation to Nginx closing a connection at 65 seconds. That remains an unverified hypothesis without a server TCP capture. All 14 keepalives targeted RPC. After 75 seconds, RPC succeeded on 6/6 and the first cross-origin `POST /a2a` succeeded on 0/6. Across the two historical campaigns, first-attempt A2A was 0/15. Thirteen agents completed RPC before A2A cancellation. Two already had failed tunnels. These first-attempt failures remain unresolved. Later retries cannot change the archived results.

The [transport](packages/transport/src/transport/nullContactTransport.ts) retries once through the same READY Nym session only when `mixFetch` reports exactly `operation was canceled` or the SDK form `hyper error: operation was canceled`. This covers GET, allowlisted JSON-RPC reads and read-only `POST /a2a` fixture calls (ping, quote or empty request). The original deadline and cancellation signal still apply. There is no clearnet fallback. Unknown RPC methods, batch calls and `eth_sendRawTransaction` are never automatically retried. A canceled request may have reached the server. New soak records retain first failures and report post-idle first-attempt and final outcomes separately.

The honeypot's `/a2a` is an A2A-style JSON interaction fixture with a custom ping response. It does not implement the full A2A protocol. A configured `RESET_TOKEN` enables the unauthenticated reset `401` guard verified by the [local regression test](packages/honeypot/test/honeypot.test.ts). The campaigns did not measure deployed reset authorization.

## Quickstart

Use Node.js `^22.13.0 || >=24` and npm workspaces at the repository root. Tests need permission to bind ephemeral loopback listeners and create temporary directories in the workspace. The [CI workflow](.github/workflows/ci.yml) uses Node 22 on Ubuntu.

```sh
npm ci
npm run build
npm run typecheck
npm run lint
npm test
npm run verify:proof
```

[Offline verification](packages/verifier/src/verifyProofs.ts) checks the five archived files against their SHA-256 digests at `4c58109`, recomputes benchmark, fleet and regional statistics, reconciles server totals, checks for unmasked IPs and resolves local documentation links. It checks internal consistency. It cannot recover omitted packets, authenticate server logs or establish current network availability. `npm run docs:proof` regenerates the interpretation, Stage 10 results and report mirror. The validator also recomputes the two new groups from 13 redacted agent files.

Use `npm run dev:web` for local development or `npm run build:web` for the production build. The screenshot shows the local production build on 2027-01-02 before any live application requests.

![Idle browser console with Nym-only discovery and opt-in Direct baseline](assets/nullcontact-console-live.png)

### Optional live measurements

Smoke and report perform deliberate OFF requests. Review the direct traffic inventory below before running. The receipt check sends no direct RPC, signature or transaction.

```sh
npm run verify:receipts
npm run smoke -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535
npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20 --concurrency 1
```

`npm run report` writes to a new ignored `reports/runs/<timestamp>-<random>/` by default. Use `--out-dir` for a fresh custom directory. Existing report files are refused before network access. Each finished window gets a checkpoint. New reports include Node, OS, HEAD when available, scheduling, sanitized configuration and `totalEvents`. The CLI returns 0 only for `PASSED` and 1 for `MEASURED_WITH_FAILURES`, `GATE_ONLY` or failure. A gate without a configured honeypot cannot measure the three public flows.

### Repeating the soak

Each invocation runs one agent, five cycles by default. For the nine-agent design, run three simultaneous agents in each of three regions, using distinct names, random run IDs and fresh output paths. Use ten cycles per agent, as in this single-agent example. Collect the finished output files in the same directory before aggregation.

```sh
npm run soak -- --agent-name tokyo-1 --region AP-Northeast --location Tokyo --cycles 10 --idle-sec 75 --out reports/runs/fleet/tokyo-1.json
npm run aggregate:soak -- reports/runs/fleet/*.json
```

The soak returns 1 if any acceptance criterion fails. `--out` preserves a redacted Session #1 checkpoint if Session #2 fails to return. The [offline aggregator](packages/verifier/src/aggregateSoak.ts) accepts finished `soak-agent-v2` outputs with common targets, unique identities and overlapping execution. Aggregation success only means the input was processed. Check `overallPassed` separately.

By default each invocation uses a fresh random salt. Cross-agent exit comparisons require the same ephemeral `SOAK_FP_SALT` across the campaign. Keep it private and discard it afterward. The aggregator cannot verify shared salt provenance and restricts fingerprint comparisons to each agent. Historical counts describe distinct archived fingerprints.

To investigate idle behavior, compare fresh runs at `--idle-sec` 30, 60, 75 and 90 with `--post-idle-health`. The optional Nym HEAD to the honeypot's `/health` follows the first RPC and A2A attempts, preserving their outcomes. [Node connection logs](packages/honeypot/README.md) help correlate connection closure in controlled runs. Behind a proxy they describe only its connection to Node.

The live soak checks `eth_chainId` for 97 before discovery. Observer coverage requires the expected run ID, unique event IDs and matching method/endpoint counts. A2A alone is partial. A missing response stays unavailable. New socket diagnostics separate protected-host attempts and connections, unverified bootstrap observations and other unexpected attempts. All unexpected observations still fail the audit. An unverified handshake counter identifies timing only.

### Direct traffic outside the protected windows

The [benchmark inventory](ROUTING-REPORT.md#clearnet-exceptions-by-destination-and-purpose) contains 67 distinct exceptions. Four OFF destinations serve the two IP echoes, BSC Testnet RPC and the honeypot comparison. Another 63 host/port pairs cover the SDK directory and entry links. The gate runs the direct echoes after its protected window. Direct benchmark workers expose source IP, timing, HTTP headers and the comparison payload to their destination.

Separate from those 67 entries, [captureDirectBaseline()](packages/verifier/src/soak.ts) runs before Session #1 on **each** soak agent. It first attempts `GET https://api.ipify.org?format=json` for the direct IP, then `GET https://ipinfo.io/json` for ASN, city, country and a fallback IP even if ipify succeeded. Both services see the source IP, request timing and headers. The historical files retain summaries. New runs also retain redacted OFF events.

The browser loads the page, local scripts, PNGs and fonts directly from the app origin. Live `1` runs protected discovery and inspection only. Live `D` and the full-demo buttons require confirmation before one direct comparison. That comparison makes up to four HTTPS GETs to the honeypot in order, `/echo`, `/agent-card.json`, `/pixel.png` and `/observer/events`. They expose the caller IP and browser metadata, including a deliberate pixel hit. The direct log is read directly before Nym starts. The direct and protected buckets use separate random IDs. Timing and request contents can still correlate visits.

### Verifier Environment Variables & Flags

| Setting | Behavior |
| --- | --- |
| `BSC_TESTNET_RPC_URL` | Defaults to `https://data-seed-prebsc-1-s1.bnbchain.org:8545`. |
| `ERC8004_REGISTRY_ADDRESS` / `--registry` | Optional. Enables `eth_getCode`, `ownerOf`, and `tokenURI` checks (`0x8004A818BFB912233c491871b3d84c89A494BD9e` on BSC Testnet). |
| `ERC8004_AGENT_ID` / `--agent-id` | Target ERC-8004 token ID (archived honeypot agent is `3535`). |
| `HONEYPOT_URL` / `--honeypot-url` | Public HTTPS origin of a consenting honeypot server. See [packages/honeypot/README.md](packages/honeypot/README.md). |
| `NYM_ENTRY_HOSTS` | Optional comma-separated operator-pinned gateways (`host:port` or `[IPv6]:port`; bare host permits only port `9001`). |
| `--redact-ip` / `--no-redact-ip` | Smoke and report output redact IP addresses by default. Soak output always redacts them. |
| `--samples <1..200>` | Samples per comparison group (default `20`). |
| `--concurrency <1..6>` | Optional bounded concurrency for isolated cold benchmark workers (default `1`; warm windows always run sequentially). |

## Architecture and limits

The [web console](apps/web) uses native PNG assets and self-hosted Inter and Geist Mono WOFF2 fonts. The [production Nginx headers](infra/nginx/nullcontact-headers.conf) set CSP, opener and embedder policies, no-referrer and nosniff. The [page policy](apps/web/index.html) limits image sources to the same origin. It does not restrict the opt-in baseline fetches. The [shared package](packages/shared) defines event types and redaction. The [transport](packages/transport) guards HTTPS, RPC, DNS and WSS. The [honeypot](packages/honeypot) and [verifier](packages/verifier) supply separate server-side observations and local measurements.

- The [destination policy](packages/transport/src/policy/egressPolicy.ts) checks scheme, host, port and literal IP restrictions. An explicit inspection grant can allow an additional metadata host. Preflight DNS-answer checks for hostnames are opt-in via `verifyHostDnsResolution: true`. A DNS check does not pin the subsequent connection. The [sanitizer](packages/transport/src/sanitizer/agentMetadataSanitizer.ts) suppresses automatic asset loads. Only a subset of assets match tracking heuristics.
- The browser uses a fresh worker for each session ([#7548](https://github.com/nymtech/nym/issues/7548)). A verifier isolate runs one SDK instance with socket hooks. A failed session cannot restart in the same verifier window. Soak Session #2 launches a different worker. The UI requires READY plus a fresh echo for rotation. The stricter soak also requires dual echo agreement, changed exit, tunnel-down rejection and a final A2A success.
- The 30-second RPC keepalive ([#7558](https://github.com/nymtech/nym/issues/7558)) tests liveness on one origin. Periodic probes can be fingerprinted. The guarded request budget ([#7569](https://github.com/nymtech/nym/issues/7569)) limits the request line, headers, body and 512 bytes of headroom to less than 8192 bytes. TLS, cover traffic and Poisson traffic remain enabled. Explicit DoH endpoints and CLI worker termination address [#7570](https://github.com/nymtech/nym/issues/7570).
- The viem client disables CCIP-Read and viem-level retries. [RecoverableTxMachine](packages/transport/src/tx/recoverableTxMachine.ts) has an instance-local submission lock. Separate instances must coordinate externally. Its configurable defaults cap gas at 1,000,000 and gas price at 50 gwei. It precomputes the transaction hash and supports an optional pending store. An ambiguous broadcast enters `UNKNOWN`. Recovery checks the transaction, receipt and registry event. Only explicit `rebroadcastIfAbsent: true` with an available signed snapshot permits resending identical bytes after an absent lookup. Protect the pending store.
- Directory and entry operators see client connection metadata. Timing, payloads, shared exits and on-chain activity can correlate requests. Browser permissions such as `wss:` cannot constrain every dependency. [SocketAudit](packages/verifier/src/socketAudit.ts) sees same-isolate Node TCP/TLS hooks. It cannot cover OS DNS, UDP, existing sockets, native code or other processes. Neither mechanism guarantees anonymity.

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

  // Discovery labels the target chain. Check the actual provider first.
  if (await publicClient.getChainId() !== 97) throw new Error('Expected BSC Testnet');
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

## License

[MIT](LICENSE)
