# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is
pre-1.0: minor versions may change behavior and configuration.

## [Unreleased]

### Fixed

- A recording started while an earlier `media_record_stop` or a failed
  `media_record_start` was still finishing could become impossible to stop.
- `media_record_stop` reported success for a recording that lost audio to a
  failed file write. It now returns an `internal` error whose `detail` describes
  the partial recording, and the `record_stop` event carries `incomplete: true`.
- A failed tool call (`ok:false`) now also sets `isError: true` on the MCP
  result. The JSON payload is unchanged, and a SIP failure that is a call outcome
  still returns `ok:true` without the flag.
- A client over `limits.max_sessions_total` now gets an `initialize` error that
  names the limit. The daemon used to answer with a success and a session id
  that returned 404 on every later request.
- Tool descriptions: `ua_destroy` no longer claims to end the MCP session, and
  `ua_create`, `media_play` and `dtmf_send` say what they wait for. `call_wait`
  is no longer described as the only blocking tool.
- Outbound SIP over TLS now presents the certificate configured in
  `tls.client_cert` and `tls.client_key`. The daemon checked the pair at load but
  always presented its own self-signed certificate, so a peer that requires a
  specific client certificate refused it.

### Security

- `/mcp` now answers 403 to a request whose `Origin` header is not listed in the
  new policy key `auth.allowed_origins` (default: empty). Clients that send no
  `Origin` header, as native MCP clients do, are unaffected.
- Release archives are built with Go 1.27.5, which fixes
  [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038),
  [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049),
  [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) and
  [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) in the standard library. If
  you build from source, use Go 1.26.12, 1.27.5 or newer.

## [0.1.2] - 2026-12-06

Security and dependency release. The daemon's SIP behavior and its MCP tool
surface are unchanged from 0.1.1.

### Security

- Updated `github.com/gobwas/ws` from 1.3.2 to 1.5.0 to fix
  [GO-2026-6940](https://pkg.go.dev/vuln/GO-2026-6940). It is reachable through
  `sipgo.Server.ListenAndServe` in the vendored sipgo module. If you build from
  source, rebuild to pick it up.

### Changed

- **Building from source now needs Go 1.26 or newer** (the `go` directive moved
  from 1.25 to 1.26 because `gobwas/ws` 1.5.0 requires it). Release archives are
  built with Go 1.27.4 and need nothing installed.
- Updated the MCP Go SDK from 1.6.1 to 1.9.0, and `sipclient-proxy` to match.
  SDK 1.9.0 changed three behaviors the proxy depended on:
  - It adds protocol-version `_meta` fields to every request. The proxy no
    longer forwards them upstream, where a stateful server rejects them.
  - A log message relayed after the proxy re-opens its upstream session was
    dropped when the client's request carried no log level. It is now delivered.
  - A timed-out request returns at once instead of waiting for the cancel
    notification, so a stalled log-level change holds the proxy's level lock for
    the handshake timeout only.
- Updated `github.com/icholy/digest` from 0.1.22 to 1.2.1 in the vendored sipgo
  module (digest authentication).
- Pinned GitHub Actions `setup-go` to 7.1.0.
- `THIRD_PARTY_NOTICES.md`: `gobwas/ws` heading updated and the `gobwas/pool`
  entry removed, since it is no longer a dependency.

### Notes

- The MCP specification deprecates its logging and sampling features (protocol
  2026-07-28). They keep working in SDK 1.9.0 for at least twelve months, and the
  proxy still relays `logging/setLevel` and log messages. The linter exclusion
  for this is scoped to `internal/proxy` and should be revisited when the SDK
  removes them.

## [0.1.1] - 2026-11-11

Documentation and test-suite changes only. The daemon and proxy behave as in
0.1.0.

### Added

- [docs/credentials-and-agents.md](docs/credentials-and-agents.md): how to give
  an AI agent SIP accounts without putting passwords in tool calls, using
  `sipclient-proxy`, and what the Claude Code permission and auto-mode rules can
  and cannot do.
- [llms-install.md](llms-install.md), a step-by-step installation guide written
  for AI coding agents, and a ready-to-paste install prompt in the README.

### Fixed

- Several timing- and port-dependent tests could fail on slow shared CI
  runners. They now poll instead of sleeping for fixed times, use wider
  machine-speed margins, retry on a port collision, and no longer leave a
  goroutine running after the test that started it.

## [0.1.0] - 2026-11-11

First public release.

### Added

- **`sipclient-mcpd`**, a daemon that serves MCP over streamable HTTP at `/mcp`
  and drives a real SIP user agent, with bearer-token authentication and a
  separate admin token for configuration changes.
- **User agents** (`ua_create`, `ua_status`, `ua_destroy`): register against a
  registrar or run in direct IP-to-IP mode, over UDP, TCP or TLS, with RTP or
  SDES-SRTP media, re-registration, digest authentication, and CRLF or OPTIONS
  NAT keepalive.
- **Calls** (`call_dial`, `call_answer`, `call_reject`, `call_hangup`,
  `call_list`, `call_status`): outbound and inbound, 3xx redirect following
  (`limits.max_redirects`), RFC 4028 session timers, and a declarative
  `media_plan` that runs play, record, DTMF and wait steps without further round
  trips.
- **Call transfer** (`call_transfer`): blind and attended transfer with SIP REFER,
  reporting the outcome from the transferee's NOTIFY messages.
- **Events** (`call_wait`, `call_events`): an ordered, bounded per-call event log
  and a blocking wait for the next matching event.
- **DTMF** (`dtmf_send`, `dtmf_received`): RFC 4733 telephone-event, in-band
  tones and SIP INFO, in both directions.
- **Media** (`media_play`, `media_record_start`, `media_record_stop`): G.711
  mu-law and A-law, prompts by registered name only, recordings as WAV artifacts.
- **Diagnostics** (`call_ladder`, `capture_start`, `capture_stop`,
  `quality_get`): SIP ladder diagrams as text, Mermaid or JSON; per-call pcap
  capture; passive RTP statistics with an E-model MOS estimate. Secrets in
  signalling (digest credentials and SDES keys) are redacted from ladders and
  captures.
- **Runtime configuration** (`config_get`, `config_set`, `admin_token_rotate`)
  over MCP with the admin token. On first run the daemon creates its own state
  file and mints its tokens; `--print-tokens` recovers them.
- **Policy**: destination allow/deny lists, limits (concurrent calls, call
  duration, sessions, user agents, waiters), a prompt allow-list, TLS trust
  settings, capture and artifact retention caps.
- **`sipclient-proxy`**, an optional local stdio MCP server that keeps SIP
  account passwords in a local file so the model never sees them. See
  [docs/sipclient-proxy.md](docs/sipclient-proxy.md).
- A companion agent skill and setup guides in English, Traditional Chinese and
  Japanese.
- Cross-compiled release archives with SHA-256 sums (`make dist`,
  `make proxy-dist`). They are not signed with a developer identity and not notarized (macOS
  binaries carry only the Go linker's ad-hoc signature).

### Security

- Outbound TLS verifies the peer certificate by default, using the system roots
  or `tls.ca_bundle`. Skipping verification requires the explicit
  `tls.insecure_skip_verify: true`, which logs a warning.
- Capped the SIP server transactions kept for retransmission handling at 1024
  per process (above the cap a transaction is released when its handler returns,
  as before), so a flood of distinct requests can no longer pin unbounded memory.
- Each TCP/TLS listener limits inbound connections to 50 and closes idle
  connections; the HTTP listener times out slow pre-authentication connections.
- SDP from a peer is validated (IPv4 literal `c=` addresses only; multicast,
  broadcast and out-of-range ports refused), and RTP from an unexpected source
  is dropped.

### Notes for upgrading from earlier builds

These apply only if you ran an earlier build with a policy file of your own.

- **Removed configuration keys.** The policy keys `webhooks:` and `quality:`
  (`webhooks.allow`, `webhooks.deny`, `webhooks.allow_http`,
  `webhooks.allow_private_addresses`, `webhooks.connect_timeout_ms`,
  `quality.pesq_python`, `quality.pesq_script`) were never wired to any
  behavior and have been removed, and so has the `profiles:` registry (accounts
  are now given inline to `ua_create`). The policy file is read strictly, so a
  file that still contains one of these keys is rejected at startup, even if
  the block is empty. If the error message mentions `webhooks` or `quality`,
  delete the whole `webhooks:` or `quality:` block from your policy file; the
  daemon then starts normally and behavior is unchanged.
- **Stricter validation.** `ua_create` rejects values outside sane limits
  (`expires_s` above 86400, `session_expires_s` above 7200, an unknown
  `keepalive` mode), and a `media_plan` step carrying a field its operation does
  not use is rejected with `invalid_argument` instead of being ignored.
- **Media-plan steps are bounded** by `limits.max_step_duration_s` (default 180).

[0.1.2]: https://github.com/Sanntsu-Corporation/sipclient-mcp/releases/tag/v0.1.2
[0.1.1]: https://github.com/Sanntsu-Corporation/sipclient-mcp/releases/tag/v0.1.1
[0.1.0]: https://github.com/Sanntsu-Corporation/sipclient-mcp/releases/tag/v0.1.0
