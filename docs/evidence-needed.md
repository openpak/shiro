# Evidence needed

## Resolved (2026-12-23)

1. ~~**Shiro hostnames + API shapes.**~~ **CLOSED:** RomFS `/server.json`
   extracted (`{"host": "master.shirogames.com", "port": 60442, "ssl": true}` —
   identical in base and v1.2.0). Northgard Switch compiles Haxe via HashLink/C
   directly into `main.nso` with UTF-16LE strings; Zword analysis of
   `shiro.elf` recovered `mpman.net.WSConnection` framing (unmasked client
   WebSocket frames, `X-Ident`/`X-Pass` upgrade headers), the JSON RPC envelope
   (`uid`/`cmd`/`args`), Switch `user/login` `{token, sign}`, `'X'` session
   scrambling, and all 23 `mpman` routes (`docs/protocol.md`).
2. ~~**Update module census.**~~ **CLOSED:** v1.2.0 ExeFS `main.nso` is
   byte-identical to base (`md5 79624ac42b8df953986ece576214e42f`), and all
   `nn::ssl`, `nn::socket`, `nn::account`, and `nn::friends` native bindings
   were verified in `shiro.elf`.

## Remaining live-capture items

1. **First Harbor boot against `shirod` on port 60442.** Route
   `master.shirogames.com:60442` (Traefik TLS termination -> `shirod:22670`),
   boot Northgard on Harbor, open the Multiplayer menu, and verify:
   - `X-Pass` handshake behavior (`SHIRO_HANDSHAKE_SECRET` left unset or
     operator-configured if strict checking is desired).
   - `user/login` with a real OpenPak `nx-baas` NSA `id_token` and subsequent
     `user/session` reconnect reuse of the minted `X…` SID.
   - `lobby/create`, `lobby/list`, `lobby/join`, `lobby/setData`, and
     `lobby/chat` between two clients.
2. **Exact `ranking/getUser`, `ranking/getRank`, and `ranking/getUserPos2`
   response fields.** The request shapes and `ranking/updateUser` (`Null<Bool>`)
   / `ranking/createGame` (`Null<Int>`) return types are observed; confirm on a
   live boot whether the ranking UI expects any additional keys beyond
   `uid`/`name`/`score`/`subrank`/`props`/`rankProps` and `pos`/`total`.
3. **In-match gameplay server (`instance/get` & `WSService` `WSLOGIN`).**
   Verify whether Switch multiplayer matches expect a dedicated Northgard server
   from `instance/get` or fall back to P2P (`WSService.startP2PServer` +
   `user/publicIP`), and capture the exact `instance/get` response object fields
   expected by `0x6a4a58`.
