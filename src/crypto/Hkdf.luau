--!strict
--[=[
	HKDF with HMAC-SHA-256 (RFC 5869).

	@class Hkdf
]=]
local Hkdf = {}

local function load(name: string): any
	local scriptRef: any = script
	if scriptRef ~= nil then
		local target = scriptRef.Parent:FindFirstChild(name)
		if target == nil then
			error(`Missing RoCha crypto module: {name}`, 0)
		end
		return require(target)
	end
	return require("./" .. name)
end

local Bytes = load("Bytes")
local Sha256 = load("Sha256")

export type Bytes = buffer | string

local HASH_LENGTH = 32
local BLOCK_SIZE = 64
local MAX_OUTPUT_LENGTH = 255 * HASH_LENGTH

local function hmacSha256(key: Bytes, message: buffer): buffer
	local keyBytes = Bytes.toBuffer(key, "HMAC key")
	if buffer.len(keyBytes) > BLOCK_SIZE then
		keyBytes = Sha256.hash(keyBytes)
	end
	local paddedKey = buffer.create(BLOCK_SIZE)
	buffer.copy(paddedKey, 0, keyBytes, 0, buffer.len(keyBytes))
	local innerPad = buffer.create(BLOCK_SIZE)
	local outerPad = buffer.create(BLOCK_SIZE)
	for index = 0, BLOCK_SIZE - 1 do
		local byte = buffer.readu8(paddedKey, index)
		buffer.writeu8(innerPad, index, bit32.bxor(byte, 0x36))
		buffer.writeu8(outerPad, index, bit32.bxor(byte, 0x5c))
	end
	local inner = Sha256.hash(Bytes.concat({ innerPad, message }))
	return Sha256.hash(Bytes.concat({ outerPad, inner }))
end

--[=[
	HKDF-Extract: compresses input keying material into a 32-byte
	pseudorandom key. A `nil` salt is treated as 32 zero bytes.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Hkdf = RoCha.Crypto.Hkdf

	local prk = Hkdf.extract("salt", "input key material")
	local sessionKey = Hkdf.expand(prk, "session key", 32)
	print(buffer.len(prk), buffer.len(sessionKey)) -- 32 32
	```

	@param salt Bytes? -- Optional salt.
	@param inputKeyMaterial Bytes -- Input keying material.
	@return buffer -- 32-byte pseudorandom key (PRK).
]=]
function Hkdf.extract(salt: Bytes?, inputKeyMaterial: Bytes): buffer
	local ikm = Bytes.toBuffer(inputKeyMaterial, "Hkdf inputKeyMaterial")
	local actualSalt = if salt == nil
		then buffer.create(HASH_LENGTH)
		else Bytes.toBuffer(salt, "Hkdf salt")
	return hmacSha256(actualSalt, ikm)
end

--[=[
	HKDF-Expand: expands a pseudorandom key into `length` bytes of output keying
	material bound to `info`.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Hkdf = RoCha.Crypto.Hkdf

	local prk = Hkdf.extract("salt", "input key material")
	local encryptionKey = Hkdf.expand(prk, "encryption", 32)
	local macKey = Hkdf.expand(prk, "authentication", 32)
	print(buffer.len(encryptionKey), buffer.len(macKey)) -- 32 32
	```

	@param pseudoRandomKey Bytes -- PRK produced by `extract` (or another uniform key).
	@param info Bytes? -- Optional context and application-specific info.
	@param length number -- Output length in bytes, 0 through 8160 inclusive.
	@return buffer -- Output keying material of exactly `length` bytes.
]=]
function Hkdf.expand(pseudoRandomKey: Bytes, info: Bytes?, length: number): buffer
	local prk = Bytes.toBuffer(pseudoRandomKey, "Hkdf pseudoRandomKey")
	local infoBytes = if info == nil then buffer.create(0) else Bytes.toBuffer(info, "Hkdf info")
	if type(length) ~= "number" or length ~= length or length < 0 or length % 1 ~= 0 then
		error("Hkdf length must be a non-negative integer", 0)
	end
	if length > MAX_OUTPUT_LENGTH then
		error(`Hkdf length must not exceed {MAX_OUTPUT_LENGTH} bytes`, 0)
	end
	if length == 0 then
		return buffer.create(0)
	end
	local blocks = (length + HASH_LENGTH - 1) // HASH_LENGTH
	local parts: { buffer } = {}
	local previous = buffer.create(0)
	for counter = 1, blocks do
		local counterByte = buffer.create(1)
		buffer.writeu8(counterByte, 0, counter)
		previous = hmacSha256(prk, Bytes.concat({ previous, infoBytes, counterByte }))
		table.insert(parts, previous)
	end
	local full = Bytes.concat(parts)
	return Bytes.slice(full, 0, length)
end

--[=[
	Convenience wrapper for HKDF-Extract followed by HKDF-Expand.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Hkdf = RoCha.Crypto.Hkdf

	local key = Hkdf.derive("input key material", "salt", "context", 32)
	print(buffer.len(key)) -- 32
	```

	@param inputKeyMaterial Bytes -- Input keying material.
	@param salt Bytes? -- Optional salt; `nil` means 32 zero bytes.
	@param info Bytes? -- Optional context info.
	@param length number -- Output length, 0 through 8160.
	@return buffer -- Derived key material.
]=]
function Hkdf.derive(inputKeyMaterial: Bytes, salt: Bytes?, info: Bytes?, length: number): buffer
	local prk = Hkdf.extract(salt, inputKeyMaterial)
	return Hkdf.expand(prk, info, length)
end

table.freeze(Hkdf)
return Hkdf
