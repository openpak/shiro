# Northgard

OpenPak's clean-room Shiro `mpman` backend for Northgard on Nintendo Switch.

| | |
| --- | --- |
| Game | [Northgard](https://openpak.org/titles#t-72371) |
| Network | Nintendo Switch |
| Title ID | `0100A9E00D97A000` |
| Upstream endpoint | `master.shirogames.com:60442` (TLS WebSocket, RomFS `/server.json`) |
| Image | `openpak-shiro` |
| Licence | AGPL-3.0-only |

## Run

```sh
NX_INTERNAL_URL=http://127.0.0.1:20070 NX_INTERNAL_KEY=… go run ./cmd/shirod   # :22670, health :22671
```

## Test

```sh
GOWORK=off go test -race ./...
```

## Docs

- [Protocol](docs/protocol.md)
- [Deploy](docs/deploy.md)
- [Evidence needed](docs/evidence-needed.md)
- [Ports](docs/ports.md)

Live compatibility status: [openpak.org/titles#t-72371](https://openpak.org/titles#t-72371).

## Licence

AGPL-3.0-only. See [LICENSE](LICENSE).
