# Stage 10 read-only measurements - 2027-01-02 UTC

These are separate from the [original nine-agent campaign](../pure-vps-soak-proof.json).
Three Linux hosts in Tokyo, Amsterdam and Atlanta each ran three Node 22.24.0 agents.
Each agent requested ten cycles, 75 seconds idle, a health check and fresh-worker rotation.
This measures the verifier and transport. Browser isolation is covered by controller tests.
The clients used independent salts. Exit fingerprints are comparable only within each agent.

| Criterion | Recomputed result |
| --- | --- |
| Common overlap | 168936 ms |
| Strict socket audits | 18/18 sessions |
| Unexpected observations | 0/186 |
| Protected-host attempts / connected observations | 0 / 0 |
| Burst successes / attempts / requested | 90 / 90 / 90 |
| Verified blocks | 36/36, 0 unavailable |
| Tunnel-down blocks | 9/9 |
| Strict rotations | 9/9 |
| Complete / partial / unavailable observers | 9 / 0 / 0 |
| Server rows | 90 cards, 108 A2A, 0 pixel hits |
| Complete zero-pixel card coverage | 9/9 agents |
| All criteria without post-idle retry | 0/9 |
| All criteria allowing the single retry | 9/9 |

## Post-idle availability

The four additional Atlanta controls used one cycle per agent in a separate group.
Their execution overlapped the tail of the Tokyo fleet run.
Each duration has one sample. Different routes, scheduling and session lifetimes can affect results.

| Group | Idle (s) | Agents | RPC first / final | A2A first / final | A2A retries | HEAD successes / attempts |
| --- | --- | --- | --- | --- | --- | --- |
| Fleet | 75 | 9 | 9 / 9 | 0 / 9 | 9 | 9 / 9 |
| Control | 30 | 1 | 1 / 1 | 1 / 1 | 0 | 1 / 1 |
| Control | 60 | 1 | 1 / 1 | 1 / 1 | 0 | 1 / 1 |
| Control | 75 | 1 | 1 / 1 | 0 / 1 | 1 | 1 / 1 |
| Control | 90 | 1 | 1 / 1 | 0 / 1 | 1 | 1 / 1 |

The health request followed the A2A call and could use a new connection.
The client records do not identify who closed a socket. No server-side TCP trace was collected.
Observer counts are run-scoped summaries. A missing response supplies no evidence of zero hits.

## Recompute from redacted agent files

Run these commands from the repository root after building.

    npm run aggregate:soak -- reports/stage10/fleet/*.json
    npm run aggregate:soak -- reports/stage10/idle/*.json

The per-agent files include socket classifications, observer coverage and any stale-pool retries.

- [ap-tokyo-1](fleet/ap-tokyo-1.json) - COMPLETE, observed requests 22, hits 0
- [ap-tokyo-2](fleet/ap-tokyo-2.json) - COMPLETE, observed requests 22, hits 0
- [ap-tokyo-3](fleet/ap-tokyo-3.json) - COMPLETE, observed requests 22, hits 0
- [eu-amsterdam-1](fleet/eu-amsterdam-1.json) - COMPLETE, observed requests 22, hits 0
- [eu-amsterdam-2](fleet/eu-amsterdam-2.json) - COMPLETE, observed requests 22, hits 0
- [eu-amsterdam-3](fleet/eu-amsterdam-3.json) - COMPLETE, observed requests 22, hits 0
- [us-atlanta-1](fleet/us-atlanta-1.json) - COMPLETE, observed requests 22, hits 0
- [us-atlanta-2](fleet/us-atlanta-2.json) - COMPLETE, observed requests 22, hits 0
- [us-atlanta-3](fleet/us-atlanta-3.json) - COMPLETE, observed requests 22, hits 0
- [idle-30](idle/idle-30.json) - COMPLETE, observed requests 4, hits 0
- [idle-60](idle/idle-60.json) - COMPLETE, observed requests 4, hits 0
- [idle-75](idle/idle-75.json) - COMPLETE, observed requests 4, hits 0
- [idle-90](idle/idle-90.json) - COMPLETE, observed requests 4, hits 0
