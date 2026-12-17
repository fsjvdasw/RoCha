--!strict

--[=[
	@class Crypto
	Cryptographic primitives for Roblox Luau, implemented with `buffer` and
	`bit32`.

	**Read this before using Crypto for anything important:**

	- **Not independently audited.** These are straightforward Luau
	  implementations intended as building blocks, not certified cryptography.
	- **Nonce reuse is fatal.** Never reuse a nonce with the same key for
	  `ChaCha20Poly1305` or `Aes256Gcm`. Prefer the stateful `sealer`, which uses
	  an 8-byte caller-supplied unique prefix plus a 32-bit counter, and rotate
	  both key and prefix before 2^32 messages and across restarts/processes.
	- **No built-in entropy source.** Roblox does not document a
	  cryptographically secure random API. `Random.create` has no default
	  provider and never fakes one from `math.random`, `Random.new`, time, or
	  GUIDs; the caller must supply 32 bytes from a trusted entropy source.
	- **Client values are untrusted.** Anything running or stored on the client
	  is readable and modifiable by exploiters. Keys embedded in client code or
	  sent to clients are not secret. Verify and rate-limit on the server.
	- **Not hardened against every side channel.** These implementations are
	  written for clarity in a managed Luau runtime and do not claim
	  constant-time execution or resistance to all timing or fault attacks.
]=]
local Crypto = {}

local function load(name: string): any
	local scriptRef: any = script
	if scriptRef ~= nil then
		local target = scriptRef:FindFirstChild(name)
		if target == nil then
			error(`Missing RoCha crypto module: {name}`, 0)
		end
		return require(target)
	end
	return require("./crypto/" .. name)
end

local Base64 = load("Base64")
local Sha256 = load("Sha256")
local Hkdf = load("Hkdf")
local Random = load("Random")
local ChaCha20Poly1305 = load("ChaCha20Poly1305")
local Aes256Gcm = load("Aes256Gcm")
local Ed25519 = load("Ed25519")
local X25519 = load("X25519")

--[=[
	Strict RFC 4648 standard Base64 encoding and decoding.
	@prop Base64 Base64
	@within Crypto
	@readonly
]=]
Crypto.Base64 = Base64

--[=[
	SHA-256 hashing (`hash` returns 32 bytes, `hex` returns lowercase hex).
	@prop Sha256 Sha256
	@within Crypto
	@readonly
]=]
Crypto.Sha256 = Sha256

--[=[
	HKDF with HMAC-SHA-256 (RFC 5869): `extract`, `expand`, and `derive`.
	@prop Hkdf Hkdf
	@within Crypto
	@readonly
]=]
Crypto.Hkdf = Hkdf

--[=[
	Deterministic byte generator seeded by caller-supplied 32-byte entropy.
	@prop Random Random
	@within Crypto
	@readonly
]=]
Crypto.Random = Random

--[=[
	ChaCha20-Poly1305 AEAD (RFC 8439): `encrypt`, `decrypt`, and `sealer`.
	@prop ChaCha20Poly1305 ChaCha20Poly1305
	@within Crypto
	@readonly
]=]
Crypto.ChaCha20Poly1305 = ChaCha20Poly1305

--[=[
	AES-256-GCM AEAD: `encrypt`, `decrypt`, and `sealer`.
	@prop Aes256Gcm Aes256Gcm
	@within Crypto
	@readonly
]=]
Crypto.Aes256Gcm = Aes256Gcm

--[=[
	Ed25519 PureEdDSA signatures (RFC 8032).
	@prop Ed25519 Ed25519
	@within Crypto
	@readonly
]=]
Crypto.Ed25519 = Ed25519

--[=[
	X25519 Diffie-Hellman (RFC 7748).
	@prop X25519 X25519
	@within Crypto
	@readonly
]=]
Crypto.X25519 = X25519

table.freeze(Crypto)
return Crypto
