--!strict
--[=[
	SHA-256 (FIPS 180-4).

	@class Sha256
]=]
local Sha256 = {}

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

export type Bytes = buffer | string

local bit32 = bit32
local bxor = bit32.bxor
local band = bit32.band
local rshift = bit32.rshift
local lshift = bit32.lshift
local MOD = 4294967296

local K = {
	0x428a2f98,
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	0x3956c25b,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	0x12835b01,
	0x243185be,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0x0fc19dc6,
	0x240ca1cc,
	0x2de92c6f,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x06ca6351,
	0x14292967,
	0x27b70a85,
	0x2e1b2138,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	0x106aa070,
	0x19a4c116,
	0x1e376c08,
	0x2748774c,
	0x34b0bcb5,
	0x391c0cb3,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2,
}

local INITIAL = {
	0x6a09e667,
	0xbb67ae85,
	0x3c6ef372,
	0xa54ff53a,
	0x510e527f,
	0x9b05688c,
	0x1f83d9ab,
	0x5be0cd19,
}

local function rotr(value: number, bits: number): number
	return bit32.bor(rshift(value, bits), lshift(value, 32 - bits))
end

local function compress(hash: { number }, block: buffer, blockOffset: number)
	local w = table.create(64, 0)
	for index = 0, 15 do
		w[index + 1] = Bytes.readU32BE(block, blockOffset + index * 4)
	end
	for index = 17, 64 do
		local x = w[index - 15]
		local y = w[index - 2]
		local s0 = bxor(bxor(rotr(x, 7), rotr(x, 18)), rshift(x, 3))
		local s1 = bxor(bxor(rotr(y, 17), rotr(y, 19)), rshift(y, 10))
		w[index] = (w[index - 16] + s0 + w[index - 7] + s1) % MOD
	end

	local a, b, c, d, e, f, g, h =
		hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7], hash[8]
	for index = 1, 64 do
		local s1 = bxor(bxor(rotr(e, 6), rotr(e, 11)), rotr(e, 25))
		local ch = bxor(band(e, f), band(bit32.bnot(e), g))
		local temp1 = (h + s1 + ch + K[index] + w[index]) % MOD
		local s0 = bxor(bxor(rotr(a, 2), rotr(a, 13)), rotr(a, 22))
		local maj = bxor(bxor(band(a, b), band(a, c)), band(b, c))
		local temp2 = (s0 + maj) % MOD
		h = g
		g = f
		f = e
		e = (d + temp1) % MOD
		d = c
		c = b
		b = a
		a = (temp1 + temp2) % MOD
	end

	hash[1] = (hash[1] + a) % MOD
	hash[2] = (hash[2] + b) % MOD
	hash[3] = (hash[3] + c) % MOD
	hash[4] = (hash[4] + d) % MOD
	hash[5] = (hash[5] + e) % MOD
	hash[6] = (hash[6] + f) % MOD
	hash[7] = (hash[7] + g) % MOD
	hash[8] = (hash[8] + h) % MOD
end

--[=[
	Computes the 32-byte SHA-256 digest of a buffer or string.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Sha256 = RoCha.Crypto.Sha256

	local digest = Sha256.hash("abc")
	print(buffer.len(digest)) -- 32
	print(Sha256.hex("abc"))
	-- ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
	```

	@param message Bytes -- Bytes to hash.
	@return buffer -- 32-byte digest.
]=]
function Sha256.hash(message: Bytes): buffer
	local data = Bytes.toBuffer(message, "Sha256 message")
	local length = buffer.len(data)
	local paddedLength = ((length + 9 + 63) // 64) * 64
	local padded = buffer.create(paddedLength)
	buffer.copy(padded, 0, data, 0, length)
	buffer.writeu8(padded, length, 0x80)
	local bitLengthLow = (length * 8) % MOD
	local bitLengthHigh = length // 536870912
	Bytes.writeU32BE(padded, paddedLength - 8, bitLengthHigh)
	Bytes.writeU32BE(padded, paddedLength - 4, bitLengthLow)

	local hash = table.clone(INITIAL)
	for offset = 0, paddedLength - 1, 64 do
		compress(hash, padded, offset)
	end

	local digest = buffer.create(32)
	for index = 1, 8 do
		Bytes.writeU32BE(digest, (index - 1) * 4, hash[index])
	end
	return digest
end

--[=[
	Computes the SHA-256 digest and returns it as lowercase hexadecimal.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	print(RoCha.Crypto.Sha256.hex("abc"))
	-- ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
	```

	@param message Bytes -- Bytes to hash.
	@return string -- 64-character lowercase hexadecimal digest.
]=]
function Sha256.hex(message: Bytes): string
	return Bytes.hex(Sha256.hash(message))
end

table.freeze(Sha256)
return Sha256
