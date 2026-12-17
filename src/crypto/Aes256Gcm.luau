--!strict
--[=[
	AES-256-GCM AEAD (NIST SP 800-38D) with 256-bit keys and 96-bit nonces.

	**Never reuse a nonce with the same key.** Nonce reuse in GCM can reveal
	plaintext XOR relationships, leak the authentication key, and allow forged
	messages. Prefer `sealer`, which assigns sequential nonces from an 8-byte
	prefix, or provide a nonce guaranteed unique for the key.

	This implementation has not been independently audited.

	@class Aes256Gcm
]=]
local Aes256Gcm = {}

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
local Aes256 = load("Aes256")
local NonceSequence = load("NonceSequence")

export type Bytes = buffer | string

export type Encrypted = {
	ciphertext: buffer,
	tag: buffer,
}

export type Sealed = {
	nonce: buffer,
	ciphertext: buffer,
	tag: buffer,
}

export type Sealer = {
	seal: (self: Sealer, plaintext: Bytes, aad: Bytes?) -> Sealed,
}

local bit32 = bit32
local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift

local function toKey(value: any): buffer
	local key = Bytes.toBuffer(value, "Aes256Gcm key")
	if buffer.len(key) ~= 32 then
		error("Aes256Gcm key must be 32 bytes", 0)
	end
	return key
end

local function toNonce(value: any): buffer
	local nonce = Bytes.toBuffer(value, "Aes256Gcm nonce")
	if buffer.len(nonce) ~= 12 then
		error("Aes256Gcm nonce must be 12 bytes", 0)
	end
	return nonce
end

local function toAad(value: any): buffer
	if value == nil then
		return buffer.create(0)
	end
	return Bytes.toBuffer(value, "Aes256Gcm aad")
end

-- GHASH over GF(2^128) using 128-bit values as four big-endian 32-bit words.
local function gfMul(x: { number }, y: { number }): { number }
	local z0, z1, z2, z3 = 0, 0, 0, 0
	local v0, v1, v2, v3 = y[1], y[2], y[3], y[4]
	for bitIndex = 0, 127 do
		local word = bitIndex // 32 + 1
		local bit = band(rshift(x[word], 31 - (bitIndex % 32)), 1)
		if bit == 1 then
			z0 = bxor(z0, v0)
			z1 = bxor(z1, v1)
			z2 = bxor(z2, v2)
			z3 = bxor(z3, v3)
		end
		local lsb = band(v3, 1)
		local old0, old1, old2 = v0, v1, v2
		v0 = rshift(v0, 1)
		v1 = bor(rshift(v1, 1), lshift(band(old0, 1), 31))
		v2 = bor(rshift(v2, 1), lshift(band(old1, 1), 31))
		v3 = bor(rshift(v3, 1), lshift(band(old2, 1), 31))
		if lsb == 1 then
			v0 = bxor(v0, 0xE1000000)
		end
	end
	return { z0, z1, z2, z3 }
end

-- Absorbs whole and zero-padded partial blocks into the GHASH accumulator.
local function ghashBlocks(h: { number }, initial: { number }, data: buffer): { number }
	local y = { initial[1], initial[2], initial[3], initial[4] }
	local length = buffer.len(data)
	local offset = 0
	while offset < length do
		local block = buffer.create(16)
		buffer.copy(block, 0, data, offset, math.min(16, length - offset))
		local x = {
			Bytes.readU32BE(block, 0),
			Bytes.readU32BE(block, 4),
			Bytes.readU32BE(block, 8),
			Bytes.readU32BE(block, 12),
		}
		y = gfMul({
			bxor(y[1], x[1]),
			bxor(y[2], x[2]),
			bxor(y[3], x[3]),
			bxor(y[4], x[4]),
		}, h)
		offset += 16
	end
	return y
end

local function computeGhash(h: { number }, aad: buffer, ciphertext: buffer): buffer
	local lengthBlock = buffer.create(16)
	local aadHigh = buffer.len(aad) // 536870912
	local aadLow = (buffer.len(aad) * 8) % 4294967296
	local cipherHigh = buffer.len(ciphertext) // 536870912
	local cipherLow = (buffer.len(ciphertext) * 8) % 4294967296
	Bytes.writeU32BE(lengthBlock, 0, aadHigh)
	Bytes.writeU32BE(lengthBlock, 4, aadLow)
	Bytes.writeU32BE(lengthBlock, 8, cipherHigh)
	Bytes.writeU32BE(lengthBlock, 12, cipherLow)

	local y = ghashBlocks(h, { 0, 0, 0, 0 }, aad)
	y = ghashBlocks(h, y, ciphertext)
	y = ghashBlocks(h, y, lengthBlock)

	local out = buffer.create(16)
	Bytes.writeU32BE(out, 0, y[1])
	Bytes.writeU32BE(out, 4, y[2])
	Bytes.writeU32BE(out, 8, y[3])
	Bytes.writeU32BE(out, 12, y[4])
	return out
end

local function inc32(counterBlock: buffer)
	local value = Bytes.readU32BE(counterBlock, 12)
	if value == 0xFFFFFFFF then
		value = 0
	else
		value += 1
	end
	Bytes.writeU32BE(counterBlock, 12, value)
end

-- GCTR starting at the initial counter block (the first block uses it as-is).
local function gctr(roundKeys: { { number } }, initialCounter: buffer, input: buffer): buffer
	local length = buffer.len(input)
	local out = buffer.create(length)
	local counter = Bytes.clone(initialCounter)
	local offset = 0
	while offset < length do
		local keystream = Aes256.encryptBlock(roundKeys, counter)
		local chunk = math.min(16, length - offset)
		for index = 0, chunk - 1 do
			buffer.writeu8(
				out,
				offset + index,
				bxor(buffer.readu8(input, offset + index), buffer.readu8(keystream, index))
			)
		end
		offset += chunk
		if offset < length then
			inc32(counter)
		end
	end
	return out
end

local function makeNonceBlock(nonce: buffer): buffer
	local j0 = buffer.create(16)
	buffer.copy(j0, 0, nonce, 0, 12)
	buffer.writeu8(j0, 15, 1)
	return j0
end

local function authKeyWords(roundKeys: { { number } }): { number }
	local hBytes = Aes256.encryptBlock(roundKeys, buffer.create(16))
	return {
		Bytes.readU32BE(hBytes, 0),
		Bytes.readU32BE(hBytes, 4),
		Bytes.readU32BE(hBytes, 8),
		Bytes.readU32BE(hBytes, 12),
	}
end

local function computeTag(
	roundKeys: { { number } },
	j0: buffer,
	authKey: { number },
	aad: buffer,
	ciphertext: buffer
): buffer
	local ghash = computeGhash(authKey, aad, ciphertext)
	local encryptedJ0 = Aes256.encryptBlock(roundKeys, j0)
	local tag = buffer.create(16)
	for index = 0, 15 do
		buffer.writeu8(
			tag,
			index,
			bxor(buffer.readu8(encryptedJ0, index), buffer.readu8(ghash, index))
		)
	end
	return tag
end

--[=[
	Encrypts and authenticates a plaintext with a caller-provided 12-byte nonce.
	The nonce must never be reused with the same key.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.Aes256Gcm

	local key = getSecretKey() -- 32 bytes kept secret
	local nonce = getUniqueNonce() -- 12 bytes never reused with `key`
	local sealed = AEAD.encrypt(key, nonce, "hello", "metadata")
	print(buffer.len(sealed.ciphertext)) -- 5
	print(buffer.len(sealed.tag)) -- 16

	local plaintext = AEAD.decrypt(key, nonce, sealed.ciphertext, sealed.tag, "metadata")
	print(buffer.tostring(plaintext)) -- "hello"
	```

	@param key Bytes -- 32-byte key.
	@param nonce Bytes -- 12-byte unique nonce.
	@param plaintext Bytes -- Data to encrypt.
	@param aad Bytes? -- Optional associated data authenticated but not encrypted.
	@return Encrypted -- `ciphertext` and 16-byte `tag` buffers.
]=]
function Aes256Gcm.encrypt(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes?): Encrypted
	local keyBytes = toKey(key)
	local nonceBytes = toNonce(nonce)
	local plaintextBytes = Bytes.toBuffer(plaintext, "Aes256Gcm plaintext")
	local aadBytes = toAad(aad)

	local roundKeys = Aes256.expandKey(keyBytes)
	local h = authKeyWords(roundKeys)
	local j0 = makeNonceBlock(nonceBytes)
	local firstCounter = Bytes.clone(j0)
	inc32(firstCounter)
	local ciphertext = gctr(roundKeys, firstCounter, plaintextBytes)
	local tag = computeTag(roundKeys, j0, h, aadBytes, ciphertext)
	return { ciphertext = ciphertext, tag = tag }
end

--[=[
	Verifies the 16-byte tag and decrypts a ciphertext. Throws on authentication
	failure without returning plaintext.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.Aes256Gcm

	local key = getSecretKey() -- 32-byte key used for encryption
	local nonce = getUniqueNonce() -- 12-byte nonce used for encryption
	local sealed = AEAD.encrypt(key, nonce, "hello", "metadata")

	local plaintext = AEAD.decrypt(key, nonce, sealed.ciphertext, sealed.tag, "metadata")
	print(buffer.tostring(plaintext)) -- "hello"

	local tampered = pcall(AEAD.decrypt, key, nonce, sealed.ciphertext, sealed.tag, "other")
	print(tampered) -- false: authentication failed
	```

	@param key Bytes -- 32-byte key.
	@param nonce Bytes -- 12-byte nonce used for encryption.
	@param ciphertext Bytes -- Encrypted bytes.
	@param tag Bytes -- 16-byte authentication tag.
	@param aad Bytes? -- Associated data used during encryption, if any.
	@return buffer -- Decrypted plaintext.
]=]
function Aes256Gcm.decrypt(
	key: Bytes,
	nonce: Bytes,
	ciphertext: Bytes,
	tag: Bytes,
	aad: Bytes?
): buffer
	local keyBytes = toKey(key)
	local nonceBytes = toNonce(nonce)
	local ciphertextBytes = Bytes.toBuffer(ciphertext, "Aes256Gcm ciphertext")
	local tagBytes = Bytes.toBuffer(tag, "Aes256Gcm tag")
	if buffer.len(tagBytes) ~= 16 then
		error("Aes256Gcm tag must be 16 bytes", 0)
	end
	local aadBytes = toAad(aad)

	local roundKeys = Aes256.expandKey(keyBytes)
	local h = authKeyWords(roundKeys)
	local j0 = makeNonceBlock(nonceBytes)
	local expected = computeTag(roundKeys, j0, h, aadBytes, ciphertextBytes)
	if not Bytes.equals(expected, tagBytes) then
		error("Aes256Gcm authentication failed", 0)
	end
	local firstCounter = Bytes.clone(j0)
	inc32(firstCounter)
	return gctr(roundKeys, firstCounter, ciphertextBytes)
end

--[=[
	Creates a stateful sealer that generates a fresh 12-byte nonce for every
	message: `prefix` (8 bytes) followed by a 32-bit big-endian counter starting
	at 0. The sealer stops after 2^32 messages.

	`prefix` must be unpredictable and unique for this key across all sealers,
	processes, and restarts; generate it from trusted entropy provided by the
	caller. Reusing a `(key, prefix)` pair repeats nonces and breaks GCM.
	`key` and `prefix` are copied when the sealer is created.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.Aes256Gcm

	local key = getSecretKey() -- 32 bytes kept secret
	local prefix = getUniquePrefix() -- 8 bytes unique per key; never reuse a (key, prefix) pair
	local sealer = AEAD.sealer(key, prefix)

	local first = sealer:seal("hello", "metadata")
	print(buffer.len(first.nonce)) -- 12
	local plaintext = AEAD.decrypt(key, first.nonce, first.ciphertext, first.tag, "metadata")
	print(buffer.tostring(plaintext)) -- "hello"

	local second = sealer:seal("world")
	-- second.nonce shares the prefix but has a different 4-byte counter
	```

	@param key Bytes -- 32-byte key.
	@param noncePrefix Bytes -- 8-byte unique prefix for this key.
	@return Sealer -- Object with `seal(plaintext, aad?) -> { nonce, ciphertext, tag }`.
]=]
function Aes256Gcm.sealer(key: Bytes, noncePrefix: Bytes): Sealer
	local keyBytes = Bytes.clone(toKey(key))
	local prefixBytes = Bytes.toBuffer(noncePrefix, "Aes256Gcm noncePrefix")
	if buffer.len(prefixBytes) ~= 8 then
		error("Aes256Gcm noncePrefix must be 8 bytes", 0)
	end
	local nextNonce = NonceSequence.new(prefixBytes)
	local sealer: Sealer = {
		seal = function(_self: Sealer, plaintext: Bytes, aad: Bytes?): Sealed
			local nonce = nextNonce()
			local encrypted = Aes256Gcm.encrypt(keyBytes, nonce, plaintext, aad)
			return {
				nonce = nonce,
				ciphertext = encrypted.ciphertext,
				tag = encrypted.tag,
			}
		end,
	}
	return table.freeze(sealer)
end

table.freeze(Aes256Gcm)
return Aes256Gcm
