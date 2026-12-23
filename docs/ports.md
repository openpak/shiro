# Ports

Claimed from the third-party-network range (`22600–22699`, one block of ten per network), after
Among Us (22600–22609), `servers/demonware` (22610–22619), `servers/eos` (22620–22629),
`servers/t17` (22630–22639), `platforms/switch/games/klei` (22640–22649), `servers/playfab` (22650–22659)
and `platforms/switch/games/spelunky2` (22660–22669).

| Port | Use |
| --- | --- |
| 22670 | HTTP/WebSocket for `master.shirogames.com:60442` (behind Traefik, which terminates the guest's TLS on port 60442) |
| 22671 | `/health` |
| 22672–22679 | reserved for this backend (game server / relay transport, if needed after live match capture) |

Northgard Switch connects to `master.shirogames.com:60442` over TLS (`ssl: true`
in RomFS `/server.json`) and upgrades to a WebSocket carrying all `mpman` JSON
RPC commands over a single connection; Traefik terminates TLS on external port
60442 and forwards plain HTTP/WebSocket to `shirod:22670`.
