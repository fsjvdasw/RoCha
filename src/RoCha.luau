--!strict

--[=[
	@class RoCha
	RoCha is a free, open-source security toolkit for Roblox. It provides
	Zod-style schema validation and sanitization, server-side building blocks
	for remote hardening, optional client-side detection hooks, and
	cryptography primitives.

	RoCha is **not** an anti-cheat and has not been independently audited.
	Everything on the client is readable and changeable by exploiters, so
	client-side results are advisory only. Roblox does not document a
	cryptographically secure entropy source, so RoCha does not pretend to have
	one; key generation requires entropy supplied by the caller.
]=]
local RoCha = {}

-- Resolve modules as Roblox Instances in Studio and as relative paths under Lune.
local function load(name: string): any
	local scriptRef: any = script
	if scriptRef ~= nil then
		local target = scriptRef:FindFirstChild(name) or scriptRef.Parent:FindFirstChild(name)
		if target == nil then
			error(`Missing RoCha module: {name}`, 0)
		end
		return require(target)
	end
	return require("./" .. name)
end

local Schema = load("Schema")
local Sanitize = load("Sanitize")
local Guard = load("Guard")
local Detection = load("Detection")
local Crypto = load("Crypto")

--[=[
	Semantic version of the installed RoCha package.
	@prop VERSION string
	@within RoCha
	@readonly
]=]
RoCha.VERSION = "0.1.0"

--[=[
	Schema validation module.
	@prop Schema Schema
	@within RoCha
	@readonly
]=]
RoCha.Schema = Schema

--[=[
	Value normalization helpers for untrusted input.
	@prop Sanitize Sanitize
	@within RoCha
	@readonly
]=]
RoCha.Sanitize = Sanitize

--[=[
	Server-side remote guarding helpers.
	@prop Guard Guard
	@within RoCha
	@readonly
]=]
RoCha.Guard = Guard

--[=[
	Optional, best-effort client-side tripwires. Advisory only: reports never
	kick or ban, can be bypassed, and may be false positives.
	@prop Detection Detection
	@within RoCha
	@readonly
]=]
RoCha.Detection = Detection

--[=[
	Cryptographic primitives: Base64, SHA-256, HKDF-SHA256, ChaCha20-Poly1305,
	AES-256-GCM, Ed25519, X25519, and entropy-provider random bytes.
	@prop Crypto Crypto
	@within RoCha
	@readonly
]=]
RoCha.Crypto = Crypto

table.freeze(RoCha)

return RoCha
