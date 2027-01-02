# NullContact routing report

The [Nym reporting guide](https://nym.com/docs/developers/routing-report) covers outbound flows, source IP, bypasses and latency. This report separates the workstation benchmark, the server comparison, two testnet writes, the two historical soak campaigns and a separate Stage 10 rerun. Run `npm run build` and `npm run verify:proof` to check the archived evidence offline.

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

### Per-agent results

| Agent | Burst | p50 discovery / inspection / A2A (ms) | Probes blocked | Post-idle RPC / A2A | Rotation | In-band requests / pixels | Socket observations / unexpected |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ap-tokyo-1 | 10/10 | 3629.13 / 960.71 / 915.11 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| ap-tokyo-2 | 10/10 | 3605.81 / 968.41 / 850.50 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| ap-tokyo-3 | 10/10 | 3389.38 / 979.42 / 924.18 | 4/4 | pass / fail | fail | unknown | 14 / 2 |
| eu-amsterdam-1 | 10/10 | 4089.00 / 879.31 / 1019.04 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| eu-amsterdam-2 | 10/10 | 4813.83 / 1293.89 / 1220.49 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| eu-amsterdam-3 | 10/10 | 3136.69 / 919.67 / 1037.08 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| us-atlanta-1 | 0/10 | - / - / - | 1/4 | fail / fail | fail | unknown | 20 / 0 |
| us-atlanta-2 | 10/10 | 2431.14 / 886.89 / 669.24 | 4/4 | pass / fail | pass | 21 / 0 | 20 / 0 |
| us-atlanta-3 | 0/10 | - / - / - | 1/4 | fail / fail | fail | 1 / 0 | 20 / 0 |

The ap-tokyo-2 A2A p50 is 850.50 ms. Bootstrap p50 / p95 were 6527 / 11957 ms. Successful bursts had p50 / p95 of 3720.26 / 10938.04 ms for discovery, 972.94 / 7019.98 ms for inspection and 948.49 / 1407.65 ms for A2A.

## Stage 10 rerun - first attempts and recovery

The [separate 2027-01-02 rerun](reports/stage10/RESULTS.md) used three agents per Linux VPS in Tokyo, Amsterdam and Atlanta. After 75 seconds idle, RPC succeeded on 9/9 but **A2A still failed on the first attempt on all nine agents**. Each recorded `hyper error: operation was canceled`. A single same-session Nym retry returned HTTP 200 on 9/9. Full acceptance was **0/9 without idle retries, 9/9 with the retry allowed**. The earlier `5f1df70` result remains `overallPassed: 0/9`.

- Availability was 90/90 burst cycles, 36/36 verified blocks including 9/9 tunnel-down probes and 9/9 strict rotations.
- All 18 sessions passed strict audit with 0 unexpected observations out of 186. The nine observer responses covered 90 cards and 108 A2A requests with 0 observed pixel hits.
- In a separate Atlanta control, the first POST succeeded after 30 and 60 seconds and needed a retry after 75 and 90 seconds. One sample per duration and no server TCP capture leave the cause unresolved.

The CLI rerun measures transport behavior. The [browser regression tests](apps/web/test/controller.test.ts) independently check isolation of the direct run ID and retention of negative evidence.

## Workstation benchmark - 2027-01-01T06:40:13.883Z

The [workstation benchmark](reports/proof.json) recorded `MEASURED_WITH_FAILURES`. Its 63 direct + 63 Nym windows and 1 separate gate produced 660 benchmark + 10 gate = 670 protected TCP/TLS observations, with 0 unexpected. All 670 local `remoteAddress` values across 63 hostnames are masked as `198.18.x.x`, consistent with proxy/TUN addressing. The workstation configuration and remote-peer attribution are unverified. The three-continent Linux VPS campaign supplies separate socket evidence.

| Evidence | Accounting |
| --- | --- |
| Live events, including local policy decisions | 130 routed + 125 deliberate OFF + 87 blocked + 5 unverified = 347 events (historical `totalRequests`) |
| Unverified | 4 Nym cold timeouts plus 1 discarded keepalive result |
| Bypass probes | 5 live probes + 1 in-memory redirect fixture, all blocked |
| Pixel fields | 82 local decisions across 41 protected card inspections, including gate and warm prime |
| Successful Nym cold samples | 17/19/20 for discovery, inspection and interaction respectively, each out of 20 |

Latency uses nearest-rank p50 and p95 over successes only. Failure rates include all attempts. Cold includes bootstrap for Nym. Warm follows one untimed prime. Four cold windows overlapped in the archive. The [README example](README.md#optional-live-measurements) is a fresh measurement with `--concurrency 1`. The original CLI flags were not archived.

### Live gate

BSC Testnet 0x61, block 0x90cba27, registry 0x8004A818BFB912233c491871b3d84c89A494BD9e.
The gate contributed 10 socket observations.
Echo comparisons used full IP addresses before any masking.

| Service | Direct | Nym | Different |
| --- | --- | --- | --- |
| https://api.ipify.org?format=json | 154.44.x.x | 132.243.x.x | yes |
| https://icanhazip.com | 154.44.x.x | 132.243.x.x | yes |

### Bypass probes

| Scope | Probe | Verdict | Denied bytes sent |
| --- | --- | --- | --- |
| LOCAL_IN_MEMORY | REDIRECT | BLOCKED | 0 |
| LIVE | DISALLOWED_DESTINATION | BLOCKED | 0 |
| LIVE | OVERSIZED_PAYLOAD | BLOCKED | 0 |
| LIVE | PRIVACY_DOWNGRADE | BLOCKED | 0 |
| LIVE | REDIRECT | BLOCKED | 0 |
| LIVE | TUNNEL_DOWN | BLOCKED | 0 |

### Measurements

To run a new paired comparison from the repository root, use

```sh
npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20 --concurrency 1
```

The report command defaults to a new ignored `reports/runs/<timestamp>-<random>/` directory. An explicit `--out-dir` must preserve existing files. Only PASSED exits 0. MEASURED_WITH_FAILURES, GATE_ONLY and FAILED exit 1.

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

See [proof.json](reports/proof.json) for the recorded event, socket and timing rows.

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

The following 67 entries belong to the benchmark only. The subsequent sections cover the separate soak and browser baselines.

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

### Direct traffic outside the protected windows

The [benchmark inventory](#clearnet-exceptions-by-destination-and-purpose) contains 67 distinct exceptions. Four OFF destinations serve the two IP echoes, BSC Testnet RPC and the honeypot comparison. Another 63 host/port pairs cover the SDK directory and entry links. The gate runs the direct echoes after its protected window. Direct benchmark workers expose source IP, timing, HTTP headers and the comparison payload to their destination.

Separate from those 67 entries, [captureDirectBaseline()](packages/verifier/src/soak.ts) runs before Session #1 on **each** soak agent. It first attempts `GET https://api.ipify.org?format=json` for the direct IP, then `GET https://ipinfo.io/json` for ASN, city, country and a fallback IP even if ipify succeeded. Both services see the source IP, request timing and headers. The historical files retain summaries. New runs also retain redacted OFF events.

The browser loads the page, local scripts, PNGs and fonts directly from the app origin. Live `1` runs protected discovery and inspection only. Live `D` and the full-demo buttons require confirmation before one direct comparison. That comparison makes up to four HTTPS GETs to the honeypot in order, `/echo`, `/agent-card.json`, `/pixel.png` and `/observer/events`. They expose the caller IP and browser metadata, including a deliberate pixel hit. The direct log is read directly before Nym starts. The direct and protected buckets use separate random IDs. Timing and request contents can still correlate visits.

### Browser connect-src

The [production Nginx header snippet](infra/nginx/nullcontact-headers.conf) and [browser report](apps/web/src/engine/reportExport.ts) list `'self'`, `wss:` for entry gateways, and the following HTTPS origins for `connect-src`. These permissions do not establish what traffic occurred. The [HTML policy](apps/web/index.html) further limits images to the app origin.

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

## SDK versions recorded in the archive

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
- A failed verifier session stops in its isolate (#7548). Session #2 uses a fresh worker. CLI exit and explicit DoH settings address #7570.
- The routing benchmark sends no transactions. A configured HTTPS honeypot is independent of the optional registry checks.
- Cold includes client connection setup and Nym bootstrap. OS DNS and upstream caches may persist. Warm means primed client, not guaranteed TCP reuse.
- Each warm window includes an untimed successful prime. The OFF metadata body is passed to the sanitizer as inline JSON.
- Timings exclude failed observations. Failure rates include unmeasured attempts after setup or priming failure.

### Additional verification boundaries

Hostname DNS validation before dispatch is opt-in (`verifyHostDnsResolution`). The destination policy checks schemes, configured hosts, permitted ports and restricted IP literals. The [Fetch redirect statuses](https://fetch.spec.whatwg.org/#redirect-status) are 301, 302, 303, 307 and 308. A 304 does not trigger a follow-up.

[RecoverableTxMachine](packages/transport/src/tx/recoverableTxMachine.ts) uses an instance-local lock and configurable gas caps (defaults of 1,000,000 gas and 50 gwei). Explicit `rebroadcastIfAbsent: true` can resend the same signed bytes from a pending snapshot when the hash is absent.

New soak runs check chain 97 with `eth_chainId` before discovery. A complete observer result requires scoped method/endpoint counts including metadata. A missing response stays unavailable. Bootstrap diagnostics for unlisted, non-protected hosts confer no gateway authorization. A single unexpected observation fails the session. See [measurement instructions](README.md#repeating-the-soak).

## Separate historical evidence

### Historical hostile-server comparison

The [four server rows](reports/hostile-server-diff.json) share `runId=stage4-proof-01`, allowing correlation in this historical experiment. Mode is a caller claim. The observer recorded the direct card and pixel, and the protected card and A2A request. This comparison is separate from the benchmark and soak runs.

| Caller-claimed mode | Endpoint | Observed IP (Redacted) | Tracking Pixel Hit | Provenance Note |
| --- | --- | --- | --- | --- |
| DIRECT_BASELINE | /agent-card.json | 154.44.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /agent-card.json | 152.53.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /a2a | 152.53.x.x | no | A2A endpoint contacted [ipSource=x-real-ip] |
| DIRECT_BASELINE | /pixel.png | 154.44.x.x | YES | IP-logging tracking pixel fetched [ipSource=x-real-ip] |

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

| Agent | Burst | p50 discovery / inspection / A2A (ms) | Probes blocked | Post-idle RPC / A2A | Rotation | In-band requests / pixels | Socket observations / unexpected |
| --- | --- | --- | --- | --- | --- | --- | --- |
| us-west-1 | 5/5 | 3912.32 / 1695.74 / 937.60 | 4/4 | pass / fail | pass | 11 / 0 | 20 / 0 |
| us-west-2 | 5/5 | 4818.61 / 1218.78 / 1224.05 | 4/4 | pass / fail | pass | 11 / 0 | 20 / 0 |
| ap-tokyo-1 | 5/5 | 3281.17 / 1260.50 / 1295.19 | 4/4 | pass / fail | fail | unknown | 20 / 0 |
| ap-tokyo-2 | 5/5 | 3731.04 / 1082.40 / 999.91 | 4/4 | pass / fail | pass | 11 / 0 | 20 / 0 |
| eu-frankfurt-1 | 5/5 | 2806.27 / 799.43 / 894.95 | 4/4 | pass / fail | pass | 11 / 0 | 20 / 0 |
| eu-frankfurt-2 | 5/5 | 3414.15 / 951.79 / 797.68 | 4/4 | pass / fail | pass | 11 / 0 | 20 / 0 |

The earlier fleet recorded 11 exit fingerprints. Bootstrap p50 / p95 were 10045 / 14859 ms. Burst p50 / p95 were 3765.09 / 10110.06 ms for discovery, 1057.87 / 9677.09 ms for inspection and 969.31 / 2392.99 ms for A2A. The median post-idle RPC was 3410.44 ms.
