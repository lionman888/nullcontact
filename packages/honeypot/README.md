# NullContact honeypot

Use only with consenting test participants. This demo stores raw IP addresses
in memory. The CORS-readable observer shows masked IP addresses and user
agents by default. Keep credentials and personal data out of demo payloads.

After the workspace build, run `npm start --workspace=@nullcontact/honeypot`
for the Node listener on `127.0.0.1:8787`. Set `HOST`, `PORT`, `AGENT_NAME`,
`PUBLIC_ORIGIN` (the reverse proxy's HTTPS origin), `OBSERVER_TOKEN` and
`RESET_TOKEN` as needed. Import
`startHoneypotServer` from `@nullcontact/honeypot/server` to start a test
listener on a free loopback port. Call `await server.close()` after use.

Node uses the socket peer by default. Set `TRUSTED_PROXY_HEADER` to
`x-real-ip` or `cf-connecting-ip` only when the server is reachable solely
through a trusted proxy that overwrites that header. An absent or invalid
address falls back to the socket peer. Legacy `TRUST_PROXY_HEADERS=true`
selects `x-real-ip` and enables forwarded origin handling. An explicit
`TRUSTED_PROXY_HEADER=none` disables both.

To deploy the Worker with an authenticated Wrangler CLI, run
`wrangler secret put RESET_TOKEN` and optionally `wrangler secret put OBSERVER_TOKEN`
before `wrangler deploy` in this package. The Worker uses CF-Connecting-IP
and request.cf geolocation when supplied by Cloudflare. If the IP header is
absent the peer is unknown. Neither runtime performs an external ASN lookup.

## Interpreting evidence

- `GET /observer/events` returns the last 200 card, pixel and A2A requests
  in chronological order and summarizes those retained events. The response
  echoes the selected `runId` (null for the default buffer) and records the
  HTTP method on each row. The web console requires a matching run ID and
  method before displaying server verification. Raw IPs require
  both `?redact=false` and `Authorization: Bearer <token>` with the observer
  or reset token. Only `allowPublicRawIps: true` (`ALLOW_PUBLIC_RAW_IPS=true`)
  allows that query without authentication. Keep this option off on public servers.
- Send `?runId=demo_01` or `X-NullContact-Run-Id: demo_01` to isolate a demo.
  Use 4 to 64 ASCII letters, digits, underscores or hyphens. Card links and
  redirect targets preserve the run ID. IDs separate observations but anyone
  who knows an ID can write to its buffer. Use a fresh random ID for each run.
- `POST /observer/reset` clears only the selected run, or the default buffer
  when no run ID is supplied. Set `RESET_TOKEN` to require its bearer token
  on every reset. An observer token alone leaves resets public.
- Ring buffers live in memory per Node process or Worker isolate. The default
  buffer stays separate from the 64 most recently used named runs. Configure
  `maxRuns` and `maxEvents` per app to adjust these bounds. Scaling,
  cold starts and eviction can split or erase observations. A missing event
  alone cannot prove the absence of a network request.
- The `NYM_PROTECTED` label comes from the request header X-NullContact-Mode
  or query parameter mode. Untagged requests, including browser image loads,
  default to `DIRECT_BASELINE`. Compare individual IPs and actual request paths
  alongside the client audit. Labels do not attest to network routing.
- `GET /echo` reports the current peer without creating a hostile event.
  `GET /redirect-trap` returns a redirect, and only fetching the target
  creates a pixel observation.
- `/a2a` is an A2A-style JSON interaction fixture. It echoes requests
  including ping, quote and inspect, with no protocol version claim. Its 64 KiB
  receive cap is independent of the transport's smaller upload limit.
  It does not execute agent actions or issue binding quotes.

## Controlled idle experiments

Set `LOG_CONNECTION_LIFECYCLE=true` only for a controlled Node test. The CLI
prints JSON lines for TCP open, HTTP request and TCP close with millisecond
timestamps and a process-local connection number. Request labels are limited
to `/health`, `/agent-card.json`, `/a2a`, `/pixel.png` or `other`. No peer
address, query, run ID, headers or body is included in those lines. Keep the
logs private because timing can correlate activity across requests.

Compare close times and first-attempt POST results across separate runs with
different idle durations. A later `HEAD /health` checks origin availability
only and may use a new connection. Behind a reverse proxy these events cover
only the proxy-to-Node connection. Establishing when the public connection
closed requires evidence at the proxy. Worker deployments lack these Node hooks.
