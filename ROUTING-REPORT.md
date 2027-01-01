# NullContact routing report

2027-01-01T06:40:13.883Z - MEASURED_WITH_FAILURES

## Live gate

BSC Testnet 0x61, block 0x90cba27, registry 0x8004A818BFB912233c491871b3d84c89A494BD9e.
Protected TCP/TLS observations 670, unexpected 0.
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

See [proof.json](proof.json) for every live event, timing, socket attempt and comparison window.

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

## Installed SDKs

- @nymproject/mix-tunnel 0.3.7
- @nymproject/mix-fetch 3.1.2
- @nymproject/mix-dns 0.3.7
- @nymproject/mix-websocket 0.3.7

## Limits

- Node net.Socket.connect and tls.connect observe attempts, sometimes twice per link. They cannot see pre-existing sockets, OS DNS, UDP, native addons, captured function references, or uninstrumented threads and child processes. Gateway host and WSS port are checked against the SDK directory response or operator pins. At least one gateway must connect. This trusts that directory and does not authenticate peers.
- The client IP is visible to its gateway. Directory lookups, entry links and explicit OFF baselines are clearnet.
- TLS protects contents in transit. Operators, collusion, timing, payload identifiers and on-chain activity can still link users.
- Echo differences and socket observations are local evidence, not an anonymity guarantee or independent attestation.
- Mode headers are caller claims. The local suite uses no network and is excluded from live request counts.
- BLOCKED redirects retain the initial body byte count. No follow-up is sent. Byte counts exclude framing.
- The 30s keepalive checks liveness (#7558). The request line, headers, body and 512 bytes of headroom must total under 8192 bytes (#7569).
- Fresh isolates avoid one-shot WASM reuse (#7548). CLI exit and explicit DoH settings address #7570.
- No funds move. A configured HTTPS honeypot is independent of the optional registry checks.
- Cold includes client connection setup and Nym bootstrap. OS DNS and upstream caches may persist. Warm means primed client, not guaranteed TCP reuse.
- Each warm window includes an untimed successful prime. The OFF metadata body is passed to the sanitizer as inline JSON.
- Timings exclude failed observations. Failure rates include unmeasured attempts after setup or priming failure.

## Hostile Server Observation Diff (Server-Observed, Redacted)

Isolated demo run (`runId=stage4-proof-01`) against live `https://honeypot.lionmanlabs.top` (default IP redaction enabled per P0-3):

| Mode | Endpoint | Observed IP (Redacted) | Tracking Pixel Hit | Provenance Note |
| --- | --- | --- | --- | --- |
| DIRECT_BASELINE | /agent-card.json | 154.44.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /agent-card.json | 152.53.x.x | no | Agent registration metadata requested [ipSource=x-real-ip] |
| NYM_PROTECTED | /a2a | 152.53.x.x | no | A2A endpoint contacted [ipSource=x-real-ip] |
| DIRECT_BASELINE | /pixel.png | 154.44.x.x | YES | IP-logging tracking pixel fetched [ipSource=x-real-ip] |

Summary: Direct Baseline = `2` requests, **`1` tracking pixel hit** (`154.44.x.x`); NullContact via Nym = `2` requests, **`0` tracking pixel hits** (`152.53.x.x`; both `image` and `avatar` pixels neutralized pre-egress). Full artifact: [reports/hostile-server-diff.json](reports/hostile-server-diff.json).

## Verified Onchain Write and Recovery Evidence (BSC Testnet, Chain 97)

Executed with a disposable local-signing burner (`0x363981A57379Da8b220E1A8bc901e043fF31D4e4`, zero MetaMask RPC leak) strictly over live Nym Mainnet against official ERC-8004 `IdentityRegistry` (`0x8004A818BFB912233c491871b3d84c89A494BD9e`). Full artifact: [reports/testnet-write-proof.json](reports/testnet-write-proof.json).

| Step | Method | Precomputed == Confirmed Tx Hash | Block | Gas Used | Nym Latency | Result |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 1. Mint Agent #3535 | `register(string)` | `0xd606c314472c94ed3325cadf4424f1ecf2a323535b5ea2fa587efd75b903bcbc` | 151825160 | 177792 | 1747 ms | CONFIRMED (Session #1) |
| 2. Update Agent URI | `setAgentURI(uint256,string)` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | 47121 | 814 ms | CONFIRMED (Session #1) |
| 3. Timeout Recovery Drill | `recoverAfterUnknown` | `0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513` | 151825195 | 0 (no resend) | rotated | UNKNOWN -> Verified confirmed on Session #2 (`0` duplicate broadcasts) |

Session #1 external `SocketAudit` during live writes: `10` TCP/TLS observations (`validator.nymtech.net:443 (SDK_DIRECTORY), gateway11.lunardao.net:9001 (DIRECTORY_WSS)`), **`0` unexpected clearnet sockets**.
