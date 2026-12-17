--!strict
--[=[
	Ed25519 signatures (RFC 8032 PureEdDSA) using SHA-512.

	`keyPairFromSeed` derives the public key from a 32-byte seed (the secret
	key) exactly as RFC 8032 describes. `sign` is deterministic and produces a
	64-byte signature. `verify` enforces canonical point encodings and rejects
	non-canonical `S >= L` signatures as required by RFC 8032.

	This implementation has not been independently audited and does not
	guarantee timing side-channel resistance in the Luau runtime.

	@class Ed25519
]=]
local Ed25519 = {}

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
local Field = load("Field25519")
local Sha512 = load("Sha512")

export type Bytes = buffer | string

export type KeyPair = {
	publicKey: buffer,
	secretKey: buffer,
}

type Element = { number }

type Point = {
	X: Element,
	Y: Element,
	Z: Element,
	T: Element,
}

local LIMBS = 16
local BASE = 65536

-- Group order L = 2^252 + 27742317777372353535851937790883648493.
local L_LIMBS = table.create(LIMBS, 0)
do
	local lBytes = Bytes.fromHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	for index = 1, LIMBS do
		local offset = (index - 1) * 2
		L_LIMBS[index] = buffer.readu8(lBytes, offset) + buffer.readu8(lBytes, offset + 1) * 256
	end
end

-- p = 2^255 - 19 as 32 little-endian bytes, for strict canonical y checks.
local P_BYTES = Bytes.fromHex("ed" .. string.rep("ff", 30) .. "7f")

local D: Element = Field.d()
local TWO_D: Element = Field.add(D, D)

local function requireBytes(value: any, length: number, name: string): buffer
	local bytes = Bytes.toBuffer(value, name)
	if buffer.len(bytes) ~= length then
		error(`{name} must be exactly {length} bytes`, 0)
	end
	return bytes
end

local function clampScalar(bytes32: buffer): buffer
	local out = Bytes.clone(bytes32)
	buffer.writeu8(out, 0, bit32.band(buffer.readu8(out, 0), 248))
	buffer.writeu8(out, 31, bit32.band(buffer.readu8(out, 31), 63))
	buffer.writeu8(out, 31, bit32.bor(buffer.readu8(out, 31), 64))
	return out
end

local function limbsToBytes(limbs: { number }, count: number): buffer
	local out = buffer.create(count * 2)
	for index = 1, count do
		local limb = limbs[index]
		buffer.writeu8(out, (index - 1) * 2, limb % 256)
		buffer.writeu8(out, (index - 1) * 2 + 1, math.floor(limb / 256) % 256)
	end
	return out
end

-- Reduces a 64-byte little-endian unsigned integer modulo L using bitwise
-- long division. The remainder is kept below L after each bit, and the
-- conditional subtraction is branch-free with respect to its value.
local function reduce64(bytes64: buffer): buffer
	local remainder = table.create(LIMBS, 0)
	for bitIndex = 511, 0, -1 do
		local byte = buffer.readu8(bytes64, bitIndex // 8)
		local carry = bit32.rshift(byte, bitIndex % 8) % 2
		for index = 1, LIMBS do
			local value = remainder[index] * 2 + carry
			if value >= BASE then
				remainder[index] = value - BASE
				carry = 1
			else
				remainder[index] = value
				carry = 0
			end
		end

		local borrow = 0
		local diff = table.create(LIMBS, 0)
		for index = 1, LIMBS do
			local value = remainder[index] - L_LIMBS[index] - borrow
			if value < 0 then
				value += BASE
				borrow = 1
			else
				borrow = 0
			end
			diff[index] = value
		end
		for index = 1, LIMBS do
			remainder[index] = diff[index] + borrow * (remainder[index] - diff[index])
		end
	end
	return limbsToBytes(remainder, LIMBS)
end

-- Computes (k * a + r) mod L for 32-byte little-endian values.
local function scalarMulAdd(kBytes: buffer, aBytes: buffer, rBytes: buffer): buffer
	local k = table.create(LIMBS, 0)
	local a = table.create(LIMBS, 0)
	local r = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		local offset = (index - 1) * 2
		k[index] = buffer.readu8(kBytes, offset) + buffer.readu8(kBytes, offset + 1) * 256
		a[index] = buffer.readu8(aBytes, offset) + buffer.readu8(aBytes, offset + 1) * 256
		r[index] = buffer.readu8(rBytes, offset) + buffer.readu8(rBytes, offset + 1) * 256
	end

	local product = table.create(32, 0)
	for i = 1, LIMBS do
		local ki = k[i]
		for j = 1, LIMBS do
			product[i + j - 1] += ki * a[j]
		end
	end

	local carry = 0
	for index = 1, 32 do
		local value = product[index] + (if index <= LIMBS then r[index] else 0) + carry
		carry = math.floor(value / BASE)
		product[index] = value - carry * BASE
	end

	return reduce64(limbsToBytes(product, 32))
end

local function isCanonicalScalar(sBytes: buffer): boolean
	local limbs = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		local offset = (index - 1) * 2
		limbs[index] = buffer.readu8(sBytes, offset) + buffer.readu8(sBytes, offset + 1) * 256
	end
	for index = LIMBS, 1, -1 do
		if limbs[index] < L_LIMBS[index] then
			return true
		elseif limbs[index] > L_LIMBS[index] then
			return false
		end
	end
	return false
end

local function makePoint(X: Element, Y: Element, Z: Element, T: Element): Point
	return { X = X, Y = Y, Z = Z, T = T }
end

local function identityPoint(): Point
	return makePoint(Field.zero(), Field.one(), Field.one(), Field.zero())
end

-- Unified extended twisted-Edwards addition for a = -1 (complete because d is
-- not a square modulo p).
local function pointAdd(p: Point, q: Point): Point
	local a = Field.mul(Field.sub(p.Y, p.X), Field.sub(q.Y, q.X))
	local b = Field.mul(Field.add(p.Y, p.X), Field.add(q.Y, q.X))
	local c = Field.mul(Field.mul(p.T, TWO_D), q.T)
	local d = Field.mulSmall(Field.mul(p.Z, q.Z), 2)
	local e = Field.sub(b, a)
	local f = Field.sub(d, c)
	local g = Field.add(d, c)
	local h = Field.add(b, a)
	return makePoint(Field.mul(e, f), Field.mul(g, h), Field.mul(f, g), Field.mul(e, h))
end

local function pointDouble(p: Point): Point
	local a = Field.square(p.X)
	local b = Field.square(p.Y)
	local c = Field.mulSmall(Field.square(p.Z), 2)
	local d = Field.neg(a)
	local e = Field.sub(Field.square(Field.add(p.X, p.Y)), Field.add(a, b))
	local g = Field.add(d, b)
	local f = Field.sub(g, c)
	local h = Field.sub(d, b)
	return makePoint(Field.mul(e, f), Field.mul(g, h), Field.mul(f, g), Field.mul(e, h))
end

local function pointsEqual(p: Point, q: Point): boolean
	return Field.equal(Field.mul(p.X, q.Z), Field.mul(q.X, p.Z))
		and Field.equal(Field.mul(p.Y, q.Z), Field.mul(q.Y, p.Z))
end

local function isCanonicalY(yBytes: buffer): boolean
	for index = 31, 0, -1 do
		local value = buffer.readu8(yBytes, index)
		local limit = buffer.readu8(P_BYTES, index)
		if value < limit then
			return true
		elseif value > limit then
			return false
		end
	end
	return false
end

-- Decodes a compressed Edwards point. Rejects non-canonical y >= p, y values
-- with no valid x, and x = 0 with the sign bit set.
local function decodePoint(bytes32: buffer): Point?
	local signBit = bit32.band(buffer.readu8(bytes32, 31), 0x80) ~= 0
	local yBytes = Bytes.clone(bytes32)
	buffer.writeu8(yBytes, 31, bit32.band(buffer.readu8(yBytes, 31), 0x7f))
	if not isCanonicalY(yBytes) then
		return nil
	end

	local y = Field.fromBytes(yBytes)
	local ySquared = Field.square(y)
	local u = Field.sub(ySquared, Field.one())
	local v = Field.add(Field.mul(D, ySquared), Field.one())
	local x = Field.sqrtRatio(u, v)
	if x == nil then
		return nil
	end
	if Field.isZero(x) and signBit then
		return nil
	end
	if Field.isNegative(x) ~= signBit then
		x = Field.neg(x)
	end
	return makePoint(x, y, Field.one(), Field.mul(x, y))
end

-- Encodes a point as y with the least significant bit of x in bit 255.
local function encodePoint(p: Point): buffer
	local zInverse = Field.invert(p.Z)
	local x = Field.mul(p.X, zInverse)
	local y = Field.mul(p.Y, zInverse)
	local yBytes = Field.toBytes(y)
	if Field.isNegative(x) then
		buffer.writeu8(yBytes, 31, bit32.bor(buffer.readu8(yBytes, 31), 0x80))
	end
	return yBytes
end

local function buildTable(p: Point): { Point }
	local multiples = table.create(16)
	multiples[1] = identityPoint()
	multiples[2] = p
	for index = 3, 16 do
		multiples[index] = pointAdd(multiples[index - 1], p)
	end
	return multiples
end

local function addNibble(result: Point, multiples: { Point }, nibble: number): Point
	result = pointDouble(pointDouble(pointDouble(pointDouble(result))))
	return pointAdd(result, multiples[nibble + 1])
end

local function pointScalarMulWithTable(multiples: { Point }, scalar: buffer): Point
	local result = identityPoint()
	for byteIndex = 31, 0, -1 do
		local byte = buffer.readu8(scalar, byteIndex)
		result = addNibble(result, multiples, bit32.rshift(byte, 4))
		result = addNibble(result, multiples, bit32.band(byte, 15))
	end
	return result
end

local function pointScalarMul(p: Point, scalar: buffer): Point
	return pointScalarMulWithTable(buildTable(p), scalar)
end

local function decodeBasePoint(): Point
	local point = decodePoint(
		Bytes.fromHex("5866666666666666666666666666666666666666666666666666666666666666")
	)
	if point == nil then
		error("Ed25519 base point initialization failed", 0)
	end
	return point :: Point
end

local BASE_POINT = decodeBasePoint()
local BASE_TABLE: { Point }? = nil

local function pointScalarMulBase(scalar: buffer): Point
	if BASE_TABLE == nil then
		BASE_TABLE = buildTable(BASE_POINT)
	end
	return pointScalarMulWithTable(BASE_TABLE :: { Point }, scalar)
end

--[=[
	Derives an Ed25519 key pair from a 32-byte seed. `secretKey` is a fresh copy
	of the seed and is what `sign` expects; `publicKey` is the 32-byte encoded
	public key.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Ed25519 = RoCha.Crypto.Ed25519

	local seed = getSecretSeed() -- 32 bytes from a trusted source
	local keyPair = Ed25519.keyPairFromSeed(seed)
	print(buffer.len(keyPair.publicKey)) -- 32
	print(buffer.len(keyPair.secretKey)) -- 32

	local signature = Ed25519.sign("hello", keyPair.secretKey)
	print(Ed25519.verify(signature, "hello", keyPair.publicKey)) -- true
	```

	@param seed Bytes -- 32-byte secret seed.
	@return KeyPair -- `{ publicKey, secretKey }`, both 32-byte buffers.
]=]
function Ed25519.keyPairFromSeed(seed: Bytes): KeyPair
	local seedBytes = requireBytes(seed, 32, "Ed25519 seed")
	local secretKey = Bytes.clone(seedBytes)
	local hash = Sha512.hash(secretKey)
	local scalar = clampScalar(Bytes.slice(hash, 0, 32))
	local publicKey = encodePoint(pointScalarMulBase(scalar))
	return table.freeze({
		publicKey = publicKey,
		secretKey = secretKey,
	})
end

--[=[
	Produces a deterministic RFC 8032 Ed25519 signature over `message`.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Ed25519 = RoCha.Crypto.Ed25519

	local keyPair = Ed25519.keyPairFromSeed(getSecretSeed()) -- 32-byte seed
	local signature = Ed25519.sign("hello", keyPair.secretKey)
	print(buffer.len(signature)) -- 64
	print(Ed25519.verify(signature, "hello", keyPair.publicKey)) -- true
	```

	@param message Bytes -- Message bytes to sign.
	@param secretKey Bytes -- 32-byte secret seed (as returned by `keyPairFromSeed`).
	@return buffer -- 64-byte signature: encoded R followed by S.
]=]
function Ed25519.sign(message: Bytes, secretKey: Bytes): buffer
	local seed = requireBytes(secretKey, 32, "Ed25519 secretKey")
	local msg = Bytes.toBuffer(message, "Ed25519 message")
	local hash = Sha512.hash(seed)
	local scalar = clampScalar(Bytes.slice(hash, 0, 32))
	local prefix = Bytes.slice(hash, 32, 32)
	local publicKey = encodePoint(pointScalarMulBase(scalar))

	local r = reduce64(Sha512.hash(Bytes.concat({ prefix, msg })))
	local rEncoded = encodePoint(pointScalarMulBase(r))
	local k = reduce64(Sha512.hash(Bytes.concat({ rEncoded, publicKey, msg })))
	local s = scalarMulAdd(k, scalar, r)
	return Bytes.concat({ rEncoded, s })
end

--[=[
	Verifies an Ed25519 signature. Returns `false` for invalid signatures,
	including tampered messages, non-canonical encodings, invalid points, and
	`S >= L`. Throws if a parameter is not a buffer/string or has the wrong
	byte length (64 for the signature, 32 for the public key).

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Ed25519 = RoCha.Crypto.Ed25519

	local keyPair = Ed25519.keyPairFromSeed(getSecretSeed()) -- 32-byte seed
	local signature = Ed25519.sign("hello", keyPair.secretKey)

	print(Ed25519.verify(signature, "hello", keyPair.publicKey)) -- true
	print(Ed25519.verify(signature, "tampered", keyPair.publicKey)) -- false
	```

	@param signature Bytes -- 64-byte signature to verify.
	@param message Bytes -- Message bytes that were signed.
	@param publicKey Bytes -- 32-byte encoded public key.
	@return boolean -- True only if the signature is valid under RFC 8032.
]=]
function Ed25519.verify(signature: Bytes, message: Bytes, publicKey: Bytes): boolean
	local sig = requireBytes(signature, 64, "Ed25519 signature")
	local pub = requireBytes(publicKey, 32, "Ed25519 publicKey")
	local msg = Bytes.toBuffer(message, "Ed25519 message")

	local rBytes = Bytes.slice(sig, 0, 32)
	local sBytes = Bytes.slice(sig, 32, 32)
	if not isCanonicalScalar(sBytes) then
		return false
	end

	local aPoint = decodePoint(pub)
	if aPoint == nil then
		return false
	end
	local rPoint = decodePoint(rBytes)
	if rPoint == nil then
		return false
	end

	local k = reduce64(Sha512.hash(Bytes.concat({ rBytes, pub, msg })))
	local left = pointScalarMulBase(sBytes)
	local right = pointAdd(rPoint :: Point, pointScalarMul(aPoint :: Point, k))
	return pointsEqual(left, right)
end

table.freeze(Ed25519)
return Ed25519
