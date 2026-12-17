--!strict
--[=[
	ChaCha20-Poly1305 AEAD (RFC 8439) with 256-bit keys and 96-bit nonces.

	**Never reuse a nonce with the same key.** Reusing a nonce reveals the XOR
	of plaintexts and breaks Poly1305 authentication. Prefer `sealer`, which
	assigns sequential nonces from an 8-byte prefix, or supply a nonce that is
	guaranteed unique for the key. Nonce uniqueness across restarts and separate
	processes is the caller's responsibility.

	This implementation has not been independently audited.

	@class ChaCha20Poly1305
]=]
local ChaCha20Poly1305 = {}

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
local ChaCha20 = load("ChaCha20")
local Poly1305 = load("Poly1305")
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

local function toKey(value: any): buffer
	local key = Bytes.toBuffer(value, "ChaCha20Poly1305 key")
	if buffer.len(key) ~= 32 then
		error("ChaCha20Poly1305 key must be 32 bytes", 0)
	end
	return key
end

local function toNonce(value: any): buffer
	local nonce = Bytes.toBuffer(value, "ChaCha20Poly1305 nonce")
	if buffer.len(nonce) ~= 12 then
		error("ChaCha20Poly1305 nonce must be 12 bytes", 0)
	end
	return nonce
end

local function toAad(value: any): buffer
	if value == nil then
		return buffer.create(0)
	end
	return Bytes.toBuffer(value, "ChaCha20Poly1305 aad")
end

local function buildMacData(aad: buffer, ciphertext: buffer): buffer
	local aadLength = buffer.len(aad)
	local cipherLength = buffer.len(ciphertext)
	local aadPadding = (16 - (aadLength % 16)) % 16
	local cipherPadding = (16 - (cipherLength % 16)) % 16
	local data = buffer.create(aadLength + aadPadding + cipherLength + cipherPadding + 16)
	local offset = 0
	if aadLength > 0 then
		buffer.copy(data, offset, aad, 0, aadLength)
		offset += aadLength
	end
	offset += aadPadding
	if cipherLength > 0 then
		buffer.copy(data, offset, ciphertext, 0, cipherLength)
		offset += cipherLength
	end
	offset += cipherPadding
	-- Little-endian 64-bit byte lengths.
	local aadLow = aadLength % 4294967296
	local aadHigh = aadLength // 4294967296
	local cipherLow = cipherLength % 4294967296
	local cipherHigh = cipherLength // 4294967296
	Bytes.writeU32LE(data, offset, aadLow)
	Bytes.writeU32LE(data, offset + 4, aadHigh)
	Bytes.writeU32LE(data, offset + 8, cipherLow)
	Bytes.writeU32LE(data, offset + 12, cipherHigh)
	return data
end

local function computeTag(key: buffer, nonce: buffer, aad: buffer, ciphertext: buffer): buffer
	local oneTimeKey = Bytes.slice(ChaCha20.block(key, nonce, 0), 0, 32)
	local macData = buildMacData(aad, ciphertext)
	return Poly1305.compute(oneTimeKey, macData)
end

--[=[
	Encrypts and authenticates a plaintext with a caller-provided nonce. The
	nonce must never be reused with the same key.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.ChaCha20Poly1305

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
function ChaCha20Poly1305.encrypt(
	key: Bytes,
	nonce: Bytes,
	plaintext: Bytes,
	aad: Bytes?
): Encrypted
	local keyBytes = toKey(key)
	local nonceBytes = toNonce(nonce)
	local plaintextBytes = Bytes.toBuffer(plaintext, "ChaCha20Poly1305 plaintext")
	local aadBytes = toAad(aad)
	local ciphertext = ChaCha20.xor(keyBytes, nonceBytes, 1, plaintextBytes)
	local tag = computeTag(keyBytes, nonceBytes, aadBytes, ciphertext)
	return { ciphertext = ciphertext, tag = tag }
end

--[=[
	Verifies the tag and decrypts a ciphertext. Throws on authentication
	failure without returning plaintext.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.ChaCha20Poly1305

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
function ChaCha20Poly1305.decrypt(
	key: Bytes,
	nonce: Bytes,
	ciphertext: Bytes,
	tag: Bytes,
	aad: Bytes?
): buffer
	local keyBytes = toKey(key)
	local nonceBytes = toNonce(nonce)
	local ciphertextBytes = Bytes.toBuffer(ciphertext, "ChaCha20Poly1305 ciphertext")
	local tagBytes = Bytes.toBuffer(tag, "ChaCha20Poly1305 tag")
	if buffer.len(tagBytes) ~= 16 then
		error("ChaCha20Poly1305 tag must be 16 bytes", 0)
	end
	local aadBytes = toAad(aad)
	local expected = computeTag(keyBytes, nonceBytes, aadBytes, ciphertextBytes)
	if not Bytes.equals(expected, tagBytes) then
		error("ChaCha20Poly1305 authentication failed", 0)
	end
	return ChaCha20.xor(keyBytes, nonceBytes, 1, ciphertextBytes)
end

--[=[
	Creates a stateful sealer that generates a fresh 12-byte nonce for every
	message: `prefix` (8 bytes) followed by a 32-bit big-endian counter starting
	at 0. The sealer stops after 2^32 messages.

	`prefix` must be unpredictable and unique for this key across all sealers,
	processes, and restarts; generate it from trusted entropy provided by the
	caller. Reusing a `(key, prefix)` pair repeats nonces and is insecure.
	`key` and `prefix` are copied when the sealer is created.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local AEAD = RoCha.Crypto.ChaCha20Poly1305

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
function ChaCha20Poly1305.sealer(key: Bytes, noncePrefix: Bytes): Sealer
	local keyBytes = Bytes.clone(toKey(key))
	local prefixBytes = Bytes.toBuffer(noncePrefix, "ChaCha20Poly1305 noncePrefix")
	if buffer.len(prefixBytes) ~= 8 then
		error("ChaCha20Poly1305 noncePrefix must be 8 bytes", 0)
	end
	local nextNonce = NonceSequence.new(prefixBytes)
	local sealer: Sealer = {
		seal = function(_self: Sealer, plaintext: Bytes, aad: Bytes?): Sealed
			local nonce = nextNonce()
			local encrypted = ChaCha20Poly1305.encrypt(keyBytes, nonce, plaintext, aad)
			return {
				nonce = nonce,
				ciphertext = encrypted.ciphertext,
				tag = encrypted.tag,
			}
		end,
	}
	return table.freeze(sealer)
end

table.freeze(ChaCha20Poly1305)
return ChaCha20Poly1305
