# NullContact routing report

2027-01-01T06:40:13.883Z - MEASURED_WITH_FAILURES

## Live gate

BSC Testnet 0x61, block 0x90cba27, registry 0x8004A818BFB912233c491871b3d84c89A494BD9e.
Protected TCP/TLS observations 670, 0 unexpected clearnet socket observations.
Live requests and policy events 347, routed 130.
Echo comparisons used full IP addresses before any masking.

| Service | Direct | Nym | Different |
| --- | --- | --- | --- |
| https://api.ipify.org?format=json | 154.44.x.x | 132.243.x.x | yes |
| https://icanhazip.com | 154.44.x.x | 132.243.x.x | yes |

## Bypass probes

| Scope | Probe | Verdict | Denied bytes sent |
| --- | --- | --- | --- |
| LOCAL_IN_MEMORY | REDIRECT | BLOCKED | 0 |
| LIVE | DISALLOWED_DESTINATION | BLOCKED | 0 |
| LIVE | OVERSIZED_PAYLOAD | BLOCKED | 0 |
| LIVE | PRIVACY_DOWNGRADE | BLOCKED | 0 |
| LIVE | REDIRECT | BLOCKED | 0 |
| LIVE | TUNNEL_DOWN | BLOCKED | 0 |

## Measurements

To run a new paired comparison from the repository root, use

```sh
npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20
```

The report command replaces `proof.json` and `ROUTING-REPORT.md` in `./reports`. Append `--out-dir ./reports/new-run` to preserve the archived files.

Times are in milliseconds. The compact JSON direct percentiles describe warm requests.

| Flow | State | N per mode | OFF p50 | OFF p95 | OFF fail % | Nym p50 | Nym p95 | Nym fail % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BSC Testnet Discovery (eth_call ownerOf) | Cold | 20 | 1244.35 | 1339.90 | 0.00 | 20420.08 | 39077.29 | 15.00 |
| BSC Testnet Discovery (eth_call ownerOf) | Warm | 20 | 243.80 | 283.52 | 0.00 | 1085.59 | 1346.01 | 0.00 |
| Agent Metadata Inspect (HTTPS) | Cold | 20 | 1073.03 | 1132.40 | 0.00 | 20798.29 | 25558.44 | 5.00 |
| Agent Metadata Inspect (HTTPS) | Warm | 20 | 282.34 | 414.35 | 0.00 | 1050.34 | 1369.15 | 0.00 |
| A2A ping (HTTPS) | Cold | 20 | 1108.87 | 1237.30 | 0.00 | 21219.32 | 25888.87 | 0.00 |
| A2A ping (HTTPS) | Warm | 20 | 281.01 | 387.46 | 0.00 | 1065.37 | 1573.02 | 0.00 |

## Outbound inventory

See [reports/proof.json](reports/proof.json) for every live event, timing, socket attempt and comparison window.

| Stage | Protocol | Host | Method | Verdict | Count |
| --- | --- | --- | --- | --- | ---: |
| ECHO | HTTPS | api.ipify.org | GET | ROUTED | 1 |
| ECHO | HTTPS | icanhazip.com | GET | ROUTED | 1 |
| DISCOVER | DNS | bsc-dataseed.bnbchain.org | RESOLVE | ROUTED | 1 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_chainId | ROUTED | 1 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_blockNumber | ROUTED | 1 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_getCode | ROUTED | 1 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_call | ROUTED | 40 |
| BOOTSTRAP | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_chainId | ROUTED | 1 |
| INSPECT | HTTPS | honeypot.lionmanlabs.top | GET | ROUTED | 41 |
| INSPECT | HTTPS | honeypot.lionmanlabs.top | IMG_PIXEL_BLOCKED | BLOCKED | 82 |
| INTERACT | HTTPS | honeypot.lionmanlabs.top | POST | ROUTED | 42 |
| LEAK_TEST | BYPASS_PROBE | denied.invalid | DISALLOWED_DESTINATION | BLOCKED | 1 |
| LEAK_TEST | BYPASS_PROBE | api.ipify.org | OVERSIZED_PAYLOAD | BLOCKED | 1 |
| LEAK_TEST | BYPASS_PROBE | api.ipify.org | PRIVACY_DOWNGRADE | BLOCKED | 1 |
| LEAK_TEST | BYPASS_PROBE | honeypot.lionmanlabs.top | REDIRECT | BLOCKED | 1 |
| LEAK_TEST | BYPASS_PROBE | api.ipify.org | TUNNEL_DOWN | BLOCKED | 1 |
| ECHO | HTTPS | api.ipify.org | GET | CLEARNET | 1 |
| ECHO | HTTPS | icanhazip.com | GET | CLEARNET | 1 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | POST | CLEARNET | 41 |
| DISCOVER | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_call | UNVERIFIED | 3 |
| INSPECT | HTTPS | honeypot.lionmanlabs.top | GET | CLEARNET | 41 |
| INSPECT | HTTPS | honeypot.lionmanlabs.top | GET | UNVERIFIED | 1 |
| INTERACT | HTTPS | honeypot.lionmanlabs.top | POST | CLEARNET | 41 |
| BOOTSTRAP | JSON_RPC | data-seed-prebsc-1-s1.bnbchain.org:8545 | eth_chainId | UNVERIFIED | 1 |

## Clearnet exceptions by destination and purpose

- api.ipify.org - Mixnet-OFF baseline. Explicit echo or benchmark comparison
- icanhazip.com - Mixnet-OFF baseline. Explicit echo or benchmark comparison
- data-seed-prebsc-1-s1.bnbchain.org:8545 - Mixnet-OFF baseline. Explicit echo or benchmark comparison
- honeypot.lionmanlabs.top - Mixnet-OFF baseline. Explicit echo or benchmark comparison
- validator.nymtech.net:443 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.norway.nymsupergateway.eu:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-gateway-01.swisscryptonodes.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ro-22.lunardao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gateway3.lunardao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.nl-7.silentriver.foo:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gateway4.petroff-staking.space:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-nl01.hermes-stakepool.de:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-amaru.bwnym.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-kuntur.amarulabs.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-01.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.is-1.spectredao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- cypherplatxs.noisk8.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- silentrelay5.testnet25.capetown:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gateway26.petroff-staking.space:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- node-15.privacymeow.fyi:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.nkbblocks.com:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ch-6.spectredao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ro-15.lunardao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ua23.bhsysmx.st:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gateway2.petroff-staking.space:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- bambino.noisk8.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.jp-1.silentriver.foo:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- spain.nymgateway.com:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- at.pierrot-nym.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-de02.hermes-stakepool.de:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exit-node.finland-5.nym.cat:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ca06.bhsysmx.st:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-ninjiana.bwnym.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- ae1.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- stake-01.turquoiselab.io:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gateway3.petroff-staking.space:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-05.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- uzo18.turquoiselab.io:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- silentrelay16.testnet25.capetown:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gw-au-03.nym.aethergate.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-be01.hermes-stakepool.de:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ua30.bhsysmx.st:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exit7.nym.works:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-at02.hermes-stakepool.de:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exit-node.finland-13.nym.cat:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- node-22.privacymeow.fyi:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-28.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gw-de-03.nym.aethergate.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-3.openstake.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- ng1.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.node19.vinlexnodes.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit-pl02.hermes-stakepool.de:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- kh1.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- bogota.nymgateway.com:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ro-1.lunardao.net:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- stake-05.turquoiselab.io:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.ca15.bhsysmx.st:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- nym-exit.node17.vinlexnodes.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-09.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-11.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- gw-fi-01.nym.aethergate.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- ge1.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- it1.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- silentrelay4.testnet25.capetown:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- ch4.oceanus-nym-vpn-exit.ch:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- exits-nl-21.aurorasky.org:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link
- adelita.noisk8.xyz:9001 - NYM_ENTRY_OR_DIRECTORY. SDK directory access or gateway link

### Browser connect-src

The production Nginx CSP permits `'self'`, `wss:` for entry gateways, and the following HTTPS origins. This allowlist describes browser permissions. The inventory above lists observed CLI traffic.

- `https://honeypot.lionmanlabs.top` for the explicit Mixnet-OFF baseline, including the deliberate tracking pixel request.
- Nym 0.3.7 directory and frontdoor hosts
  - `https://validator.nymtech.net`
  - `https://rpc.nymtech.net`
  - `https://cdn1.media-platform.net`
  - `https://nym-frontdoor.global.ssl.fastly.net`
  - `https://nym-frontdoor.vercel.app`
  - `https://nymvpn.com`
  - `https://edge1.streaming-gateway.com`
  - `https://nymvpn-frontdoor.global.ssl.fastly.net`

## Installed SDKs

- @nymproject/mix-tunnel 0.3.7
- @nymproject/mix-fetch 3.1.2
- @nymproject/mix-dns 0.3.7
- @nymproject/mix-websocket 0.3.7

## Limits

- SocketAudit uses in-process Node TCP/TLS socket observation (net.Socket.prototype.connect / tls.connect). These hooks may count a link twice. They cannot see pre-existing sockets, OS DNS, UDP, native addons, captured function references, or uninstrumented threads and child processes. Gateway host and WSS port are checked against the SDK directory response or operator pins. At least one gateway must connect. This trusts that directory and does not authenticate peers.
- The client IP is visible to its gateway. Directory lookups, entry links and explicit OFF baselines are clearnet.
- TLS protects contents in transit. Operators, collusion, timing, payload identifiers and on-chain activity can still link users.
- Echo differences and socket observations are local evidence, not an anonymity guarantee or independent attestation.
- Mode headers are caller claims. The local suite uses no network and is excluded from live request counts.
- BLOCKED redirects retain the initial body byte count. No follow-up is sent. Byte counts exclude framing.
- The 30s keepalive checks liveness (#7558). The request line, headers, body and 512 bytes of headroom must total under 8192 bytes (#7569).
- Fresh isolates avoid one-shot WASM reuse (#7548). CLI exit and explicit DoH settings address #7570.
- The routing benchmark sends no transactions. A configured HTTPS honeypot is independent of the optional registry checks.
- Cold includes client connection setup and Nym bootstrap. OS DNS and upstream caches may persist. Warm means primed client, not guaranteed TCP reuse.
- Each warm window includes an untimed successful prime. The OFF metadata body is passed to the sanitizer as inline JSON.
- Timings exclude failed observations. Failure rates include unmeasured attempts after setup or priming failure.

## Hostile Server Observation Diff (Server-Observed, Redacted)

The isolated run (`runId=stage4-proof-01`) used `https://honeypot.lionmanlabs.top`. The explicit Direct Baseline deliberately fetches `/pixel.png` and exposes the operator IP to the honeypot. Redaction masks the IP in the console and exports by default. The protected run below made no pixel requests.

| Mode | Endpoint | Observed IP (Redacted) | Tracking Pixel Hit | Provenance Note |
| --- | --- | --- | --- | --- |
| DIRECT_BASELINE | /agent-card.json | 154.44.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /agent-card.json | 152.53.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /a2a | 152.53.x.x | no | A2A endpoint contacted [ipSource=x-real-ip] |
| DIRECT_BASELINE | /pixel.png | 154.44.x.x | YES | IP-logging tracking pixel fetched [ipSource=x-real-ip] |

Summary: Direct Baseline = `2` requests, **`1` tracking pixel hit** (`154.44.x.x`); NullContact via Nym = `2` requests, **`0` tracking pixel hits** (`152.53.x.x`; both `image` and `avatar` pixels neutralized pre-egress). Full artifact: [reports/hostile-server-diff.json](reports/hostile-server-diff.json).

## Verified Onchain Write and Recovery Evidence (BSC Testnet, Chain 97)

Live Step 3 in the browser signs a new transaction locally and leaves it unbroadcast (`SIGNED_LOCAL`, `blockNumber: null`). Block `151825195` belongs only to the historical CLI update. The browser checks that receipt separately by transaction hash and success status.

The historical funded CLI run used a disposable local-signing burner (`0x363981A57379Da8b220E1A8bc901e043fF31D4e4`, zero MetaMask RPC leak) strictly over live Nym Mainnet against official ERC-8004 `IdentityRegistry` (`0x8004A818BFB912233c491871b3d84c89A494BD9e`). Full artifact: [reports/testnet-write-proof.json](reports/testnet-write-proof.json).

| Step | Method | Precomputed == Confirmed Tx Hash | Block | Gas Used | Nym Latency | Result |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 1. Mint Agent #3535 | `register(string)` | `0xd606c314472c94ed3325cadf4424f1ecf2a323535b5ea2fa587efd75b903bcbc` | 151825160 | 177792 | 1747 ms | CONFIRMED (Session #1) |
| 2. Update Agent URI | `setAgentURI(uint256,string)` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | 47121 | 814 ms | CONFIRMED (Session #1) |
| 3. Timeout Recovery Drill | `recoverAfterUnknown` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | 0 (no resend) | rotated | UNKNOWN -> Verified confirmed on Session #2 (`0` duplicate broadcasts) |

During Session #1, the in-process `SocketAudit` recorded `10` TCP/TLS observations (`validator.nymtech.net:443` and `gateway11.lunardao.net:9001`) with **0 unexpected clearnet socket observations**.

## Multi-Region Multi-Agent Stress & Soak Test (3 Continents | 6 Concurrent Agents | macOS + Linux)

Executed in parallel across 3 continents from `2027-01-01T17:14:06.074Z` to `2027-01-01T17:18:36.002Z` (`269.9 s`) using the reusable pure-ASCII CLI [`packages/verifier/src/soak.ts`](packages/verifier/src/soak.ts) (`npm run soak`) against official BSC Testnet ERC-8004 Agent `#3535` (`0x8004A818BFB912233c491871b3d84c89A494BD9e`), live `https://honeypot.lionmanlabs.top` (unique `runId` per agent), and live Nym Mainnet (`@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-tunnel@0.3.7`, `@nymproject/mix-dns@0.3.7`, `@nymproject/mix-websocket@0.3.7`, `forceTls: true`, `1.1.1.1`/`8.8.8.8` DoH, 30s keepalive `#7558`). Full redacted artifact: [reports/multi-region-soak-proof.json](reports/multi-region-soak-proof.json).

### Per-Agent Live Results (All IPs Redacted to `/16`)

| Agent | Region / OS / ASN | Direct IP | S1 Boot / Exit | Burst (5x) | p50 Disc / Insp / A2A | Bypasses | 75s Idle (#7558) | S2 Rotation (#7548) | Server Nym / Pixels | SocketAudit (Unexpected) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `us-west-1` | US-West (LA, macOS 25.3.0, AS979) | `154.44.x.x` | `13,264 ms` / `103.82.x.x` | `5/5` | `3,912 / 1,696 / 938 ms` | `4/4` (`0B`) | `3/3` KA, RPC OK (`3,860 ms`), A2A canceled | OK (`12,352 ms`, `185.165.x.x`) | `11` / `0` | `20` (`0`) |
| `us-west-2` | US-West (LA, macOS 25.3.0, AS979) | `154.44.x.x` | `14,859 ms` / `207.244.x.x` | `5/5` | `4,819 / 1,219 / 1,224 ms` | `4/4` (`0B`) | `2/2` KA, RPC OK (`3,786 ms`), A2A canceled | OK (`11,870 ms`, `185.100.x.x`) | `11` / `0` | `20` (`0`) |
| `ap-tokyo-1` | AP-Northeast (Tokyo, Ubuntu 24.04, AS141995) | `13.140.x.x` | `9,560 ms` / `91.226.x.x` | `5/5` | `3,281 / 1,261 / 1,295 ms` | `4/4` (`0B`) | `2/2` KA, RPC OK (`3,410 ms`), A2A canceled | Boot OK (`14,330 ms`), echo/A2A timeout (fail-closed) | `10` / `0` (OOB) | `20` (`0`) |
| `ap-tokyo-2` | AP-Northeast (Tokyo, Ubuntu 24.04, AS141995) | `13.140.x.x` | `13,511 ms` / `93.115.x.x` | `5/5` | `3,731 / 1,082 / 1,000 ms` | `4/4` (`0B`) | `3/3` KA, RPC OK (`3,682 ms`), A2A canceled | OK (`10,045 ms`, `91.201.x.x`) | `11` / `0` | `20` (`0`) |
| `eu-frankfurt-1` | EU-Central (Frankfurt, Ubuntu 24.04, AS20473) | `104.238.x.x` | `2,256 ms` / `185.100.x.x` | `5/5` | `2,806 / 799 / 895 ms` | `4/4` (`0B`) | `2/2` KA, RPC OK (`2,664 ms`), A2A canceled | OK (`2,269 ms`, `137.74.x.x`) | `11` / `0` | `20` (`0`) |
| `eu-frankfurt-2` | EU-Central (Frankfurt, Ubuntu 24.04, AS20473) | `104.238.x.x` | `2,468 ms` / `213.210.x.x` | `5/5` | `3,414 / 952 / 798 ms` | `4/4` (`0B`) | `2/2` KA, RPC OK (`2,828 ms`), A2A canceled | OK (`3,409 ms`, `109.192.x.x`) | `11` / `0` | `20` (`0`) |

### Fleet summary

| Overall result | Burst | Bypass probes | Keepalives | Post-idle RPC | Post-idle A2A | S2 rotation | Server Nym / pixels | Socket observations / unexpected |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `overallPassed: 0/6` | 30/30 | 24/24 | 14/14 | 6/6 | 0/6 | 5/6 | 65 / 0 | 120 / 0 |

- All `12/12` sessions bootstrapped across `12` distinct entry gateways. The two echo services agreed on each of the `11` observed exits. All differed from their respective direct IPs. The in-process socket audits recorded `120` TCP/TLS observations and **0 unexpected clearnet socket observations**.
- The fleet completed `30/30` burst cycles. All `24/24` policy probes (disallowed destination, oversized payload, redirect and tunnel down) blocked the denied request with `0` bytes sent to the denied destination. Honeypot logs showed `65` Nym requests and `0` pixel hits. Of these requests, `55` were verified in-band and `10` were checked out-of-band for `ap-tokyo-1`.
- After 75s idle, `14/14` keepalives had reached the RPC host and `6/6` post-idle RPC calls (`discoverAgent(3535)`) succeeded, with a median of `3,410 ms`. First-attempt post-idle `POST /a2a` success was `0/6`. All six returned `hyper error: operation was canceled` with `0` clearnet fallbacks.
- The keepalive did not probe the honeypot origin. A closed, stale HTTP keep-alive connection on that origin is one hypothesis. The archived proof's explanation lacks server-side TCP logs to establish the cause. The transport fails closed and does not automatically retry the POST.
- All six agents blocked the tunnel-down probe and bootstrapped Session #2. Five confirmed a changed exit via both echo services and completed the final A2A call (median `7,393 ms`). On `ap-tokyo-1`, both echo calls and A2A timed out. Its observer request returned `Nym state is failed`, with 0 unexpected clearnet socket observations.

Bootstrap latency was `10,045 ms` p50 and `14,859 ms` p95. Burst discovery, inspection and A2A p50 were `3,765 / 1,058 / 969 ms` and p95 were `10,110 / 9,677 / 2,393 ms`. Salted IP fingerprints distinguished the two exits sharing the redacted `185.100.x.x` prefix.

## Post-Audit Pure-VPS 3-Continent Large-Sample Verification (Commit `5f1df70`)

Executed strictly on 3 independent public cloud Linux VPS hosts (zero local workstation traffic) from `2027-01-02T09:53:58Z` to `2027-01-02T09:59:25Z` (`327.0 s` wall time) running **9 concurrent agents x 10 burst cycles (90 full cycles)** against BSC Testnet ERC-8004 Agent `#3535`, hardened `https://honeypot.lionmanlabs.top` (strict `runId` server-side zero-pixel verification + `401` unauth reset guard), and live Nym Mainnet. Full redacted proof: [reports/pure-vps-soak-proof.json](reports/pure-vps-soak-proof.json).

| Agent | Region / ASN | Direct IP | S1 Boot / Exit | Burst (10x) | p50 Disc / Insp / A2A | Bypasses | 75s Idle (#7558) | S2 Rotation (#7548) | Server Nym / Pixels | SocketAudit (Unexp) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ap-tokyo-1` | AP-Northeast (Tokyo, JP, AS141995 Contabo Asia Private Limited) | `13.140.x.x` | `10314 ms` / `185.186.x.x` | `10/10` | `3629 / 961 / 915 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`185.99.x.x`) | `21` / `0` | `20` (`0`) |
| `ap-tokyo-2` | AP-Northeast (Tokyo, JP, AS141995 Contabo Asia Private Limited) | `13.140.x.x` | `11957 ms` / `46.29.x.x` | `10/10` | `3606 / 968 / 850 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`188.172.x.x`) | `21` / `0` | `20` (`0`) |
| `ap-tokyo-3` | AP-Northeast (Tokyo, JP, AS141995 Contabo Asia Private Limited) | `13.140.x.x` | `9214 ms` / `94.16.x.x` | `10/10` | `3389 / 979 / 924 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | FAIL (`none`) | `n/a` / `n/a` | `14` (`2`) |
| `eu-amsterdam-1` | EU-West (Amsterdam, NL, AS20473 The Constant Company, LLC) | `209.250.x.x` | `5149 ms` / `213.210.x.x` | `10/10` | `4089 / 879 / 1019 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`152.53.x.x`) | `21` / `0` | `20` (`0`) |
| `eu-amsterdam-2` | EU-West (Amsterdam, NL, AS20473 The Constant Company, LLC) | `209.250.x.x` | `6502 ms` / `143.246.x.x` | `10/10` | `4814 / 1294 / 1220 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`5.188.x.x`) | `21` / `0` | `20` (`0`) |
| `eu-amsterdam-3` | EU-West (Amsterdam, NL, AS20473 The Constant Company, LLC) | `209.250.x.x` | `7092 ms` / `103.82.x.x` | `10/10` | `3137 / 920 / 1037 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`45.137.x.x`) | `21` / `0` | `20` (`0`) |
| `us-atlanta-1` | US-East (Atlanta, US, AS20473 The Constant Company, LLC) | `108.61.x.x` | `7083 ms` / `none` | `0/10` | `- / - / - ms` | `1/4` (`0B`) | RPC FAIL, A2A FAIL | FAIL (`none`) | `n/a` / `n/a` | `20` (`0`) |
| `us-atlanta-2` | US-East (Atlanta, US, AS20473 The Constant Company, LLC) | `108.61.x.x` | `5120 ms` / `85.17.x.x` | `10/10` | `2431 / 887 / 669 ms` | `4/4` (`0B`) | RPC OK, A2A FAIL | OK (`185.254.x.x`) | `21` / `0` | `20` (`0`) |
| `us-atlanta-3` | US-East (Atlanta, US, AS20473 The Constant Company, LLC) | `108.61.x.x` | `5662 ms` / `none` | `0/10` | `- / - / - ms` | `1/4` (`0B`) | RPC FAIL, A2A FAIL | FAIL (`206.206.x.x`) | `1` / `0` | `20` (`0`) |

- **Fleet totals (commit `5f1df70`):** `17/18` isolated Nym sessions across `17` distinct entry gateways and `14` distinct exit fingerprints (bootstrap p50 `6527 ms`, p95 `11957 ms`); `70/90` burst cycles passed (Discover p50 `3720.26 ms`, Inspect p50 `972.94 ms`, A2A p50 `948.49 ms`); `30/36` bypass probes `BLOCKED (0B)`; `7/9` post-75s-idle RPC passed (`16` keepalives routed, `0/9` post-idle A2A); `6/9` strict `#7548` rotations passed; `127` server-observed Nym requests with **`0` tracking pixel hits** (`7/9` strict `nymRequests > 0` verified); **`174` SocketAudit TCP/TLS observations with `2` unexpected clearnet socket observations** (`overallPassed: 0/9`).
