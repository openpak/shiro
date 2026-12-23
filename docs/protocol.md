# Shiro backend protocol (Northgard Switch, 0100A9E00D97A000)

Sources are our own observations of a legitimately owned copy (base + update
v1.2.0) analyzed statically via Zword (`shiro.elf`, 0-based module vaddrs) and
RomFS inspection; no vendor code, no keys/secrets, no captures from other
projects. Clean-room rules apply.

## 1. Stack verdict: HashLink/C native executable + Shiro `mpman` over TLS WebSocket

Northgard on Nintendo Switch is **not** NEX, NPLN, LDN, Photon, EOS, or
PlayFab. Unlike PC/bytecode HashLink builds (`hlboot.dat`), the Switch build is
compiled with **HashLink/C** (`hlout`, observed build path
`D:/Projects/northgard_console/bin/nx/hlout/hl/reflect.c` at `0xd87820`) directly
into native AArch64 code inside ExeFS `main.nso`.

Because HashLink `String` literals are stored as **UTF-16LE** (`uchar`) in
`.rodata`, earlier ASCII-only scanners missed all Haxe class names and protocol
strings. Static inspection of `shiro.elf` recovers the full `mpman` client stack
and RomFS contains only the 73-byte endpoint config `/server.json`.

Native `nn::` imports (observed in `.got.plt` / `.plt`):

| Module | Symbols | Verified use in `shiro.elf` |
| --- | --- | --- |
| `nn::socket` | 17 | Non-blocking TCP (`Connect` via `0x81cff0`, `Send`, `Recv`, `Select`, `GetHostByName`) |
| `nn::ssl` | 16 | TLS wrapper (`SetHostName` via `0x81d880` called from `0x60dcb0`, `DoHandshake`, `Read` via `0x81d9d0`/`0x81da60`, `Write` via `0x81d8d0`/`0x81d950`) |
| `nn::account` | 17 | User open/select, NSO check (`EnsureNetworkServiceAccountAvailable`, `ShowLicenseRequirementsForNetworkService`), NSA ID (`0x81b640`) & NSA ID token cache (`LoadNetworkServiceAccountIdTokenCache` via `0x81b670`) |
| `nn::friends` | 5 | `GetProfileList` by NSA ID (`0x81b7e0`) for friend display names |
| `nn::nifm` | 6 | Network availability |
| `nn::ec` | 1 | `ShowShopAddOnContentList` (DLC shop) |

Base and update v1.2.0 ship byte-identical ExeFS `main.nso` (`md5
79624ac42b8df953986ece576214e42f`) and identical RomFS `/server.json`.

## 2. Endpoint configuration (OBSERVED in RomFS `/server.json` & `0x5acd0`)

RomFS `/server.json` (73 bytes, identical in base and v1.2.0):

```json
{
	"host" : "master.shirogames.com",
	"port" : 60442,
	"ssl" : true
}
```

> Correction (2026-12-23): an earlier port scan of `178.33.233.205` found an
> unrelated HTTP Basic service on port `8080`. The actual game client reads
> `/server.json` in `sub_5acd0` (`0x5acd0`) and connects to
> **`master.shirogames.com:60442`** with TLS enabled (`"ssl": true`), setting
> `game = "northgard"` and `user = "northgard"`.

Local/LAN override logic observed in `0x5acd0`: when `host` equals `127.0.0.1`,
`192.168.0.33`, or ends with `.shiro.fr`, `pass` is set to `""`; otherwise the
client derives a handshake key locally in `0x5af90` (not reproduced here).

## 3. Transport: `mpman.net.WSConnection` (OBSERVED at `0x5fe4d0`, `0x5ff410`, `0x5ff790`, `0x5ffee0`)

Over the TLS socket to `master.shirogames.com:60442`, `mpman.net.WSConnection`
performs an HTTP/1.1 WebSocket upgrade (`0x5ff410`):

```http
GET / HTTP/1.1
Host: master.shirogames.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <base64(16 random bytes)>
Sec-WebSocket-Version: 13
X-Ident: northgard
X-Pass: <hex(sha1(hex(rawKeyBytes) + secretKey))>
```

The server answers with standard RFC 6455 `101 Switching Protocols` and
`Sec-WebSocket-Accept: base64(sha1(Sec-WebSocket-Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`
(`0x5ff790`).

### Critical framing quirks (OBSERVED)

* **Unmasked client→server frames (`0x5ffee0`):** `WSConnection.sendCommand`
  writes `hdr[0] = 0x80 | opcode` and `hdr[1] = payloadLen` (or `0x7e`/`0x7f`)
  with **MASK bit = 0** (unmasked). Standard RFC 6455 server libraries reject
  unmasked client frames; `shirod`'s clean-room WebSocket framer accepts both
  unmasked and masked client frames.
* **Unfragmented frames only (`0x5fe4d0`):** `WSConnection.processData` rejects
  `FIN == 0` (`Invalid WS:FIN`) and `RSV != 0` (`Invalid WS:RSV`), caps buffer
  size at `0xa00000` (10 MiB), and rejects binary frames on the master control
  connection (`Binary data is not accepted`).
* **Supported opcodes:** Text (`0x1`), Binary (`0x2`, game server only), Close
  (`0x8`), Ping (`0x9`), Pong (`0xA`).

## 4. JSON RPC command envelope (OBSERVED at `0x5fbf50`, `0x5fc490`, `0x5fc810`, `0x5fc870`, `0x5ffee0`)

Every Text WebSocket frame carries a JSON object:

* **Request / server push:**
  `{"uid": <int > 0>, "cmd": "<route>", "args": <any>}`
* **Success response:**
  `{"uid": <-request.uid>, "args": <result>}` (`cmd` omitted or empty)
* **Error response (`0x5fc810`):**
  `{"uid": <-request.uid>, "cmd": "err", "args": "<error message>"}`

Built-in client-handled server commands (`MPApi.onCommand` at `0x5f53f0`):
`log`, `ping` (echoes `args`), `wait` (returns `true`), and `lobby/*` pushes
dispatched to `MPLobby.onCommand` (`0x5f64c0`).

## 5. UserID & Session format (OBSERVED at `0x5edcc0`, `0x5ee2a0`, `0x5ee810`, `0x5ee930`, `0x5ee9b0`)

`mpman._UserID.UserID_Impl_.PF_CHARS` (`0xfdd2c8`) is `"NSIXLDWxnpOGEMm"`. Every
ID carries a 1-character platform prefix:

* `n…` — Nintendo Switch (`PlatformID.NX`)
* `L…` — Lobby (`PlatformID.Lobby`, validated in `0x5f8ea0` against `PF_CHARS`)
* `X<4-hex><base64-sha1>` — Session (`PlatformID.Session`, index 6)
* `W…` — Dedicated game server (`PlatformID.WServer`)

Session token expiry uses a 16-hour bucket (`TOKEN_PERIOD_SEC = 57600`,
observed constant `57600000.0` ms at `0xcd89d0` in `0x5ee930`):
`bucket = int(fmod(nowMs / 57600000.0, 65536.0)) & 0xffff`. The 16-bit bucket is
scrambled against the first 4 characters of the base64 SHA-1 signature
(`scrambleToken` `0x5ee810` / `unscrambleToken` `0x5ee2a0`) and encoded as 4
lowercase hex digits after `'X'`. Before issuing `user/session` (`0x5f4800`),
the client locally checks that its cached `$SID` parses as `PlatformID.Session`
with `unscrambleToken == currentToken(0)`.

## 6. Verified `mpman` command catalogue (23 client→server routes)

### Auth, session, clock & network

| Command | Request `args` (OBSERVED) | Response `args` (OBSERVED) | Code site |
| --- | --- | --- | --- |
| `user/login` | `{"uid": "n…", "name": "…", "version": 2, "token": {"token": "<NSA id_token>", "sign": "<base64(sha1(uid+token+'chk'+name))>"}}` | `{"sid": "X…", "version": 2, "time": <unix_sec>}` | `0x5f4f70`, `0x5f4da0`, `0x5f5f90` |
| `user/session` | `{"uid": "n…", "sid": "X…", "name": "…", "version": 2}` | `{"version": 2, "accept": true\|false, "time": <unix_sec>}` | `0x5f4800`, `0x5f4a90` |
| `user/time` | `{}` | `<unix_sec_float>` | `0x5f5800`, `0x5f5690` |
| `user/publicIP` | `{}` | `"<client IP>"` | `0x5fcfd0`, `0x5fcea0` |

`shirod` verifies `token.token` against `nx-baas` `POST /internal/switch/identity`
(fail-closed when `NX_INTERNAL_KEY` is unset or when `nx-baas` returns 401/403).

### Lobbies (all authenticated; server pushes `lobby/*` events to members)

| Command | Request `args` (OBSERVED) | Response / push (OBSERVED) | Code site |
| --- | --- | --- | --- |
| `lobby/create` | `{"props": {"data": {...}, "isPrivate": bool, "maxPlayers": int, "myData": "…"}}` | `"L…"` (lobby ID string) | `0x5f9220`, `0x5f8ea0` |
| `lobby/list` | `{"filters": {...}, "distance": int}` | `[{id, owner, props: {data, isPrivate, maxPlayers}, users: [{id, name, data}]}]` | `0x5f88c0`, `0x5f86a0` |
| `lobby/join` | `{"id": "L…", "data": "…"}` | Lobby object; pushes `lobby/join` `{id, uid, name, data}` to existing members | `0x5f7b80`, `0x5f7a50`, `0x5f64c0` |
| `lobby/leave` | `{"id": "L…"}` | `true`; pushes `lobby/leave` `{id, uid}` (and `lobby/transfer` if owner left) | `0x5f7d80`, `0x5f64c0` |
| `lobby/setData` | `{"id": "L…", "data": {...}}` | `true` (owner only); pushes `lobby/setData` `{id, data}` | `0x5f7430`, `0x5f64c0` |
| `lobby/setUserData` | `{"id": "L…", "data": "…"}` | `true`; pushes `lobby/setUserData` `{id, uid, data}` | `0x5f7860`, `0x5f64c0` |
| `lobby/chat` | `{"id": "L…", "msg": "…"}` | `true`; pushes `lobby/chat` `{id, uid, msg}` | `0x5f7f50`, `0x5f64c0` |
| `lobby/transfer` | `{"id": "L…", "uid": "n…"}` | `true` (owner only); pushes `lobby/transfer` `{id, uid}` | `0x5f8210`, `0x5f64c0` |
| `lobby/makeShortCode` | `{"id": "L…"}` | `{"shortCode": "…"}` | `0x5f7770`, `0x5f76f0` |
| `lobby/resolveShortCode` | `{"shortCode": "…", "filters": {...}}` | Lobby object | `0x5f8c80`, `0x5f8b90` |
| `lobby/infoInvite` | `{"invite": "…"}` | Lobby object or `null` | `0x5f8480`, `0x5f8300` |

### Ranking / GP ladder

| Command | Request `args` (OBSERVED) | Response `args` | Code site |
| --- | --- | --- | --- |
| `ranking/getUser` | `{"game": "…", "rank": "…", "uid": "n…", "v2": true}` | User rank entry or `null` (INFERRED fields) | `0x5f96a0`, `0x5f95f0` |
| `ranking/updateUser` | `{"game": "…", "rank": "…", "uid": "n…", "score": int, "props": …, "rankProps": …}` | `true` (OBSERVED `Null<Bool>`) | `0x5f9880`, `0x31b2c0` |
| `ranking/createGame` | `{"game": "…", "rank": "…", "props": …}` | `<int gameId>` (OBSERVED `Null<Int>`) | `0x5f9a90`, `0x31b330` |
| `ranking/getRank` | `{"game": "…", "rank": "…", "start": int, "count": int, "subrank": int, "v2": true}` | Array of rank entries (INFERRED fields) | `0x5f9b80` |
| `ranking/getUserPos2` | `{"game": "…", "rank": "…", "uid": "n…"}` | `{"pos": int, "total": int}` or `null` (INFERRED fields) | `0x5f9cd0`, `0x5f9640` |

### Dedicated game servers, inventory & codes

| Command | Request `args` (OBSERVED) | Response `args` | Code site |
| --- | --- | --- | --- |
| `gameserver/register` | `{"pid": int, "serverID": "…", "inGame": bool, ...}` | `true` | `0x5eb780` |
| `instance/get` | `{"game": "…", "version": "…", "zone": "…", "startParams": "…", "clientVersion": 1}` | Game server descriptor (host/port/ssl) | `0x5ebb20`, `0x5ebad0`, `0x6a4a58` |
| `inventory/get` | `{"timestamp": …, "checksum": "…"}` | `{"code": 0, "lastVersion": …, "changed": [], "checksum": "…", "reset": false}` | `0x5f1ad0` |
| `inventory/query` | `{"queries": [...]}` | `{"code": 0, "changed": [], "checksum": "…"}` | `0x5f19e4` |
| `code/redeem` | `{"code": "…"}` | `{"code": int, "changed": [{l, q, q_c}]}` | `0x5f5c60`, `0x5f5a30` |

## 7. Gameplay transport (`mpman.net.WSService` + `hxbit`, OBSERVED at `0x6003b0`, `0x600ad0`)

Gameplay state synchronization runs on `hxbit` (`hxbit.NetworkClient` /
`hxbit.ProxyHost`) over `mpman.net.WSService` WebSocket connections:

* Clients connect to a dedicated server (returned by `instance/get`) or P2P
  host (`WSService.connectTo` at `0x600ad0`) using a WebSocket upgrade with:
  * `X-Ident: "<sid>:<uid>:<name>"`
  * `X-Pass: <hex(sha1(hex(rawKeyBytes) + "WSLOGIN"))>`
* The game server (`0x6003b0`) validates the `sid` signature and period token
  against its `tokenChecks` window and exchanges binary `hxbit` frames (`SYNC`,
  `REG`, `UNREG`, `FULLSYNC`, `RPC`, `RPC_WITH_RESULT`).
* No secondary relay hostnames are hardcoded in `shiro.elf` or RomFS; server
  addresses come dynamically from `instance/get` or lobby metadata. If NAT
  traversal is needed for Switch P2P matches, `shirod` will allocate relay
  endpoints via `openpak/connectivity` rather than claiming custom ports in
  22672–22679.
