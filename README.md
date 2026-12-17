<!--moonwave-hide-after-this-line-->
# RoCha

[![CI](https://github.com/fsjvdasw/RoCha/actions/workflows/ci.yml/badge.svg)](https://github.com/fsjvdasw/RoCha/actions/workflows/ci.yml)

RoCha is a free, open-source security toolkit for Roblox, written in Luau. It provides:

- **Schema** — Zod-style schema validation for Roblox values with structured issues and clear error paths.
- **Sanitize** — normalization helpers for untrusted input: trimming, control-character removal, length limits, and number clamping.
- **Guard** — server-side helpers for wrapping `RemoteEvent` and `RemoteFunction` callbacks with positional schema validation, per-player rate limits, permission callbacks, and violation reporting.
- **Detection** — optional, best-effort client-side tripwires that report through a callback. Detection never kicks or bans.
- **Crypto** — Base64, SHA-256, HKDF-SHA256, ChaCha20-Poly1305, AES-256-GCM, Ed25519, X25519, and a deterministic byte generator seeded only by caller-supplied entropy.

RoCha is **not** an anti-cheat. It provides primitives that game developers compose on the server.

Full API documentation is generated with Moonwave: **https://fsjvdasw.github.io/RoCha/**

<!--moonwave-hide-before-this-line-->
## Installation

RoCha is published on [Wally](https://wally.run/) as `fsjvdasw/rocha`. Add it to your `wally.toml`:

```toml
[dependencies]
RoCha = "fsjvdasw/rocha@0.1.0"
```

Run `wally install`, map the generated `Packages` folder into `ReplicatedStorage` with Rojo, and require it:

```lua
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local RoCha = require(ReplicatedStorage.Packages.RoCha)
```

Alternatively, build the model directly and put it in `ReplicatedStorage`:

```sh
rojo build --output RoCha.rbxm default.project.json
```

## Modules

### Schema

`RoCha.Schema` validates strings, numbers, booleans, literals, enums, arrays, objects, maps, unions, optional values, and (in Roblox) `Vector3`, `CFrame`, and `Instance` values.

Every schema has `parse(value, options?)`, which throws a `ValidationError` with structured `issues`, and `safeParse(value, options?)`, which returns `{ success = true, data = ... }` or `{ success = false, error = ... }`.

```lua
local Schema = RoCha.Schema

local CreateAccount = Schema.object({
	username = Schema.string({ min = 3, max = 20 }),
	age = Schema.optional(Schema.number({ min = 13, max = 120, integer = true })),
})

local result = CreateAccount.safeParse({ username = "Ada", extra = true })
if not result.success then
	for _, issue in result.error.issues do
		print(issue.code, issue.message) -- "unrecognized_key" ...
	end
end

local account = CreateAccount.parse({ username = "Ada", age = 36 })
```

- Object schemas reject unknown keys by default; pass `{ unknownKeys = "strip" }` to drop them instead.
- Numbers must be finite: `NaN`, `math.huge`, and `-math.huge` are always rejected.
- Inputs are bounded by `Schema.limits` defaults (`maxStringLength`, `maxTableEntries`, `maxDepth`), which can be overridden per call.
- Roblox datatype schemas (`Schema.Vector3`, `Schema.CFrame`, `Schema.Instance`) only work in Roblox, not in Lune.

### Sanitize

`RoCha.Sanitize` normalizes untrusted values. **It is not moderation and does not replace Roblox's text filtering.** Use `TextService:FilterStringAsync` before showing player-authored text to other players.

```lua
local Sanitize = RoCha.Sanitize

local title = Sanitize.text("  Hello\0 world  ", { maxLength = 11 }) -- "Hello world"
local amount = Sanitize.clampNumber(150, 0, 100) -- 100
local singleLine = Sanitize.removeControlCharacters("a\nb\0c") -- "abc"
```

### Guard

`RoCha.Guard` wraps server-side `RemoteEvent` and `RemoteFunction` callbacks. For every invocation it applies, in order: a per-player rate limit, positional schema validation of every argument (extra arguments are rejected), an optional permission callback that must return literal `true`, and then the handler. Rejections call `onViolation`; server-side exceptions call `onError` and fail closed.

```lua
-- ServerScriptService
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local RoCha = require(ReplicatedStorage.Packages.RoCha)
local Schema = RoCha.Schema

local purchase = Instance.new("RemoteEvent")
purchase.Name = "Purchase"
purchase.Parent = ReplicatedStorage

local handle = RoCha.Guard.bindEvent(purchase, {
	schemas = {
		Schema.string({ min = 1, max = 32 }), -- item id
		Schema.number({ min = 1, max = 10, integer = true }), -- quantity
	},
	rateLimit = { maxCalls = 5, windowSeconds = 1 }, -- default: 30 calls per second
	permission = function(player, args)
		return player:GetAttribute("CanPurchase") == true
	end,
	onViolation = function(violation)
		print(violation.kind, violation.player.Name) -- "invalid_arguments", "rate_limited", ...
	end,
}, function(player, itemId, quantity)
	-- Runs only for validated, rate-limited, permitted calls.
end)

-- Later, to unbind:
handle.disconnect()
```

- Use `Guard.bindEvent` for `RemoteEvent`s, `Guard.bindFunction` for `RemoteFunction`s, or `Guard.bind` to detect which one you have.
- `rateLimit = false` disables rate limiting.
- `handle.resetPlayer(player)` clears a player's rate-limit bucket.
- Guard only checks what a remote receives; it does not know your game rules and does not trust any client value.

### Detection

`RoCha.Detection` provides optional, best-effort client-side tripwires. It reports through `onDetect` and never kicks, bans, or blocks a player by itself.

```lua
local Detection = RoCha.Detection

local decoy = Detection.honeypot({
	label = "debugBackdoor",
	confidence = "medium",
	onDetect = function(report)
		print(report.kind, report.method, report.confidence) -- "honeypot_call" "honeypot" "medium"
	end,
})

decoy("anything") -- reports once (the default), returns nil

local api = {
	reward = function(player, amount)
		return true, amount
	end,
}

local watcher = Detection.watchFunction(api, "reward", {
	onDetect = function(report)
		print(report.method, report.details.key) -- "watchFunction" "reward"
	end,
})

local ok, amount = api.reward(player, 10) -- reports once, then forwards arguments and results
watcher.disconnect() -- restores api.reward if it has not been replaced
```

- Reports are frozen tables with `kind`, `method`, `confidence`, `message`, and frozen `details`.
- Defaults: honeypots report `kind = "honeypot_call"`, `method = "honeypot"`, `confidence = "medium"`; watched functions report `kind = "function_called"`, `method = "watchFunction"`, `confidence = "low"`.
- `once = false` reports every call. Errors thrown by `onDetect` are swallowed.
- Client detection can be bypassed by exploiters and can produce false positives from legitimate code, plugins, or instrumentation. Treat reports as hints, not proof.

### Crypto

`RoCha.Crypto` provides cryptographic primitives implemented with `buffer` and `bit32`.

**Read these warnings before using Crypto for anything important:**

- **Not independently audited.** These are straightforward Luau implementations intended as building blocks, not certified cryptography. They do not claim constant-time execution or resistance to every side-channel attack.
- **Never reuse a nonce with the same key.** Nonce reuse is catastrophic for both `ChaCha20Poly1305` and `Aes256Gcm` (it reveals plaintext relationships and can allow forgeries). Prefer the stateful `sealer`, which combines an 8-byte caller-supplied prefix with a 32-bit counter and stops after 2^32 messages. The `(key, prefix)` pair must be unique across all sealers, processes, and restarts; rotate both before the counter wraps or if a process could restart with the same prefix.
- **No built-in CSPRNG.** Roblox does not document a cryptographically secure random API. `Random.create` has no default entropy provider and never fakes one from `math.random`, `Random.new`, time, or GUIDs. The caller must supply 32 bytes from a trusted external entropy source. The same 32-byte seed always produces the same stream.
- **Client values and client-side keys are not secret.** Anything running or stored on the client is readable and modifiable by exploiters. Keep keys on the server, verify and rate-limit on the server, and never treat a client-supplied value as proof of anything.
- **No `--!native`.** No module enables `--!native`, because a benefit in Roblox has not been measured. `tests/bench.luau` runs in Lune's interpreter only.

```lua
local Crypto = RoCha.Crypto

-- Hashing and strict, padded RFC 4648 Base64
print(Crypto.Sha256.hex("abc"))
	-- ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
print(Crypto.Base64.encode("RoCha")) -- "Um9DaGE="

-- ChaCha20-Poly1305 AEAD: the sealer assigns nonces from (prefix, counter)
local key = getSecretKey() -- 32 bytes from a trusted source, kept secret
local prefix = getUniquePrefix() -- 8 bytes unique per key across processes and restarts
local sealer = Crypto.ChaCha20Poly1305.sealer(key, prefix)
local sealed = sealer:seal("hello", "metadata") -- { nonce, ciphertext, tag }
local plaintext = Crypto.ChaCha20Poly1305.decrypt(
	key,
	sealed.nonce,
	sealed.ciphertext,
	sealed.tag,
	"metadata"
)
assert(buffer.tostring(plaintext) == "hello")

-- AES-256-GCM offers the same encrypt / decrypt / sealer API
local aesSealer = Crypto.Aes256Gcm.sealer(key, prefix)
local aesSealed = aesSealer:seal("hello")

-- Direct AEAD calls accept a 32-byte key, 12-byte unique nonce, and 16-byte tag
local direct = Crypto.Aes256Gcm.encrypt(key, getUniqueNonce(), "hello", "metadata")

-- HKDF-SHA256 (RFC 5869)
local sessionKey = Crypto.Hkdf.derive("input key material", "salt", "session", 32)

-- Ed25519 signatures (RFC 8032) from a 32-byte secret seed
local signingKeys = Crypto.Ed25519.keyPairFromSeed(getSecretSeed())
local signature = Crypto.Ed25519.sign("message", signingKeys.secretKey)
assert(Crypto.Ed25519.verify(signature, "message", signingKeys.publicKey))

-- X25519 key agreement (RFC 7748); sharedSecret rejects all-zero outputs
local alice = Crypto.X25519.keyPairFromSeed(getSecretSeed())
local bob = Crypto.X25519.keyPairFromSeed(getSecretSeed())
local shared = Crypto.X25519.sharedSecret(alice.secretKey, bob.publicKey)

-- Deterministic byte generator seeded only by caller-supplied entropy
local rng = Crypto.Random.create(function(byteLength)
	assert(byteLength == 32)
	return getTrustedEntropy(32) -- must be 32 bytes from a trusted source
end)
local token = rng:bytes(16)
```

Available modules under `RoCha.Crypto`:

| Module | Functions | Notes |
| --- | --- | --- |
| `Base64` | `encode(input)`, `decode(text)` | Strict padded RFC 4648 standard alphabet; rejects whitespace, URL-safe characters, non-canonical trailing bits, and bad padding. |
| `Sha256` | `hash(message)`, `hex(message)` | 32-byte digest as a buffer or 64-character lowercase hex. |
| `Hkdf` | `extract(salt?, ikm)`, `expand(prk, info?, length)`, `derive(ikm, salt?, info?, length)` | RFC 5869 with HMAC-SHA-256; output length 0–8160 bytes. |
| `Random` | `create(entropyProvider)` → `generator:bytes(n)` | Requires a provider returning 32 bytes; deterministic ChaCha20 stream with a 256 GiB output cap. |
| `ChaCha20Poly1305` | `encrypt(key, nonce, plaintext, aad?)`, `decrypt(key, nonce, ciphertext, tag, aad?)`, `sealer(key, noncePrefix)` | RFC 8439; 32-byte key, 12-byte nonce, 16-byte tag. `decrypt` throws on authentication failure. |
| `Aes256Gcm` | `encrypt(key, nonce, plaintext, aad?)`, `decrypt(key, nonce, ciphertext, tag, aad?)`, `sealer(key, noncePrefix)` | AES-256-GCM with 32-byte key, 12-byte nonce, 16-byte tag. `decrypt` throws on authentication failure. |
| `Ed25519` | `keyPairFromSeed(seed)`, `sign(message, secretKey)`, `verify(signature, message, publicKey)` | Deterministic RFC 8032 signatures; `verify` returns `false` for invalid, non-canonical, or tampered signatures and points. |
| `X25519` | `basePoint()`, `scalarMult(scalar, u)`, `keyPairFromSeed(seed)`, `sharedSecret(secretKey, publicKey)` | Raw RFC 7748 `scalarMult` may return all zeros for low-order inputs; `sharedSecret` rejects that case. |

## Security model and limitations

- **RoCha is not an anti-cheat.** It does not decide who is cheating; it supplies validation, sanitization, server-side remote hardening, advisory detection hooks, and cryptographic building blocks that developers compose.
- **Everything on the client is readable and modifiable.** Server code must treat every client value and client-side result as untrusted input. Client-side detection is advisory only and can be bypassed or produce false positives.
- **Not audited.** RoCha has not been independently audited. Do not describe it as audited, certified, or unbreakable.
- **Sanitization is not moderation.** Sanitize normalizes values; it does not replace Roblox's text filtering (`TextService:FilterStringAsync`) for player-visible text.
- **No in-engine CSPRNG is assumed.** Roblox documents `Random.new()` and `math.random()` as pseudo-random generators, and `HttpService:GenerateGUID()` only as a unique identifier generator. No cryptographically secure entropy source is documented, so RoCha requires callers to supply entropy from a trusted source and never substitutes those APIs for one.
- **Nonce reuse breaks AEAD.** Never reuse a nonce with the same key; prefer `sealer` with a fresh, unpredictable 8-byte prefix per key and rotate keys/prefixes appropriately.
- **Side channels are not fully addressed.** The Luau runtime and these implementations do not guarantee constant-time behavior.

## Development

Tooling is pinned with [Rokit](https://github.com/rojo-rbx/rokit). After installing Rokit:

```sh
rokit install
stylua --check src tests
selene src tests
lune run tests/run.luau       # dependency-free headless test suite (125 tests)
lune run tests/bench.luau     # optional interpreter-only Crypto micro-benchmark
rojo build --output RoCha.rbxm default.project.json
```

Crypto tests use official vectors from RFC 4648 (Base64), FIPS 180-4 and NIST CAVP (SHA-256), RFC 5869 (HKDF), RFC 8439 (ChaCha20, Poly1305, ChaCha20-Poly1305), NIST SP 800-38D and CAVP (AES-256-GCM), FIPS 197 (AES-256), RFC 8032 (Ed25519), and RFC 7748 (X25519), plus tampered-input and validation checks derived from them.

Roblox-only tests live in `tests/studio` (for Roblox datatypes and engine-specific behavior). Build and run the test place in Roblox Studio:

```sh
rojo build --output RoChaTests.rbxl tests/studio.project.json
```

Open `RoChaTests.rbxl` in Roblox Studio and press Play. The Output window reports the pass count; the test runner raises an error if any test fails.

No module enables `--!native`. `tests/bench.luau` measures the Crypto primitives under Lune's interpreter and cannot measure Roblox native code generation; only enable `--!native` on Roblox modules where profiling inside Roblox shows a real benefit.

## License

MIT — see [LICENSE](https://github.com/fsjvdasw/RoCha/blob/main/LICENSE).
