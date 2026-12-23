# Deploy: shiro

`cmd/shirod`, one Go binary (stdlib only), plain HTTP/WebSocket on `22670`
(health on `22671`) behind a Traefik TCP router that terminates the console's
TLS for `master.shirogames.com:60442`.

```sh
NX_INTERNAL_URL=http://127.0.0.1:20070 NX_INTERNAL_KEY=… go run ./cmd/shirod
```

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `NX_INTERNAL_URL` | `http://127.0.0.1:20070` | `nx-baas` internal API for `POST /internal/switch/identity` |
| `NX_INTERNAL_KEY` | none (required; fail-closed) | Shared key for `X-Internal-Key` to `nx-baas` |
| `SHIRO_SESSION_SECRET` | random per-boot | Signing key for `mpman` `X…` session IDs (set stably to keep sessions valid across restarts) |
| `SHIRO_HANDSHAKE_SECRET` | empty (optional) | If set, verifies `X-Pass` on WebSocket upgrade |

## Image

Built from the repo `Dockerfile`: a `golang:1.26-alpine` build stage produces
a static `/shirod` binary, which runs on `gcr.io/distroless/static` as
`nonroot:nonroot`. It exposes `22670` and `22671` and uses `/shirod` as the
entrypoint.

## Ports

See [ports.md](ports.md).

## Service

`openpak-shiro` (`shirod`): internal port `22670`, health `22671`. Upgrades
`mpman` WebSocket connections (`master.shirogames.com:60442`) and serves auth,
session, lobby, ranking, game-server registry, and inventory RPC commands.
Unknown commands and non-WebSocket HTTP requests are logged redacted
(`redact.go`: keys/shapes only, never tokens, SIDs, signatures, names, or
bodies). The `shiro.pem` leaf comes from the OpenPak CA and `.shirogames.com`
goes through the signed ceiling.

## Process termination

Send `SIGTERM` or `SIGINT` and allow at least ten seconds before forcing a stop.
Allow active requests up to six seconds to finish. Long-lived WebSocket
connections close at the drain deadline. Check the service logs before retrying
interrupted writes.
