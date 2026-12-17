# RoCha

[![CI](https://github.com/fsjvdasw/RoCha/actions/workflows/ci.yml/badge.svg)](https://github.com/fsjvdasw/RoCha/actions/workflows/ci.yml)

RoCha is a free, open-source security library for Roblox, written in Luau. It aims to give developers:

1. **Schema validation and sanitization** — Zod-style parsing for Roblox values with clear error paths.
2. **Building blocks for server-side defense** — remote guards, per-player rate limits, permission callbacks, and violation reports. RoCha is **not** an anti-cheat.
3. **Cryptography** — ChaCha20-Poly1305, AES-256-GCM, SHA-256, HKDF-SHA256, Ed25519, X25519, secure random bytes (with caller-supplied entropy), and Base64.

> **Status:** under construction. The modules are being implemented and tested in this order: Schema, Sanitize, Guard, hashing and Base64, ciphers, curves, Detection.

## Security model and honest limitations

- **RoCha is not an anti-cheat.** It does not decide who is cheating; it provides primitives that game developers compose.
- **Everything on the client is readable and modifiable.** Server code must treat every client value and client-side result as untrusted input.
- **Not audited.** RoCha has not been independently audited. Do not describe it as audited or unbreakable.
- **No in-engine CSPRNG.** Roblox documents `Random.new()` and `math.random()` as pseudo-random generators, and `HttpService:GenerateGUID()` only as a unique identifier generator. No cryptographically secure entropy source is documented. RoCha does not use `math.random`, timers, or `Random.new()` as a key source and does not fake one; key generation requires entropy supplied from a trusted source outside the game client.
- **Client detection is best-effort.** The optional Detection module can be bypassed and can produce false positives. It reports only and never kicks or bans by itself.
- **Sanitization is not moderation.** Sanitize normalizes values; it does not replace Roblox's text filtering for player-visible text.

## Installation

Once published:

```toml
[dependencies]
RoCha = "fsjvdasw/rocha@0.1.0"
```

For a Rojo project, map the installed package into `ReplicatedStorage`.

## Development

Tooling is pinned with [Rokit](https://github.com/rojo-rbx/rokit). After installing Rokit:

```sh
rokit install
stylua --check src tests
selene src tests
lune run tests/run.luau
rojo build --output RoCha.rbxm default.project.json
```

Studio-only tests live in `tests/studio`. Build and run the test place in Roblox Studio:

```sh
rojo build --output RoChaTests.rbxl tests/studio.project.json
```

Then press Play in Studio and read the Output window.

## License

MIT — see [LICENSE](https://github.com/fsjvdasw/RoCha/blob/main/LICENSE).
