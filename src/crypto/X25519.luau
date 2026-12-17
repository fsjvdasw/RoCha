--!strict
--[=[
	X25519 Diffie-Hellman over Curve25519 (RFC 7748).

	`scalarMult` is the raw RFC 7748 function: it clamps the scalar, masks the
	most significant bit of the u-coordinate, accepts non-canonical
	u-coordinates by reducing them modulo p, and returns the 32-byte
	u-coordinate. It may return all zeros for low-order inputs. Most
	applications should use `sharedSecret`, which rejects that all-zero output,
	or `keyPairFromSeed` plus `sharedSecret`.

	This implementation has not been independently audited and does not
	guarantee timing side-channel resistance in the Luau runtime.

	@class X25519
]=]
local X25519 = {}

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

export type Bytes = buffer | string

export type KeyPair = {
	publicKey: buffer,
	secretKey: buffer,
}

local A24 = 121665

local function require32(value: any, name: string): buffer
	local bytes = Bytes.toBuffer(value, name)
	if buffer.len(bytes) ~= 32 then
		error(`{name} must be exactly 32 bytes`, 0)
	end
	return bytes
end

--[=[
	Returns a fresh 32-byte buffer containing the X25519 base point encoding:
	the u-coordinate 9 as a little-endian integer.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local X25519 = RoCha.Crypto.X25519

	local basePoint = X25519.basePoint()
	print(buffer.len(basePoint)) -- 32
	print(buffer.readu8(basePoint, 0)) -- 9
	```

	@return buffer -- 32-byte base point encoding (0x09 followed by 31 zero bytes).
]=]
function X25519.basePoint(): buffer
	local out = buffer.create(32)
	buffer.writeu8(out, 0, 9)
	return out
end

--[=[
	Computes the raw X25519 scalar multiplication `X25519(scalar, u)` from
	RFC 7748. The scalar is clamped and the top bit of `u` is masked before the
	Montgomery ladder runs. Low-order `u` values can produce an all-zero
	result; use `sharedSecret` when that must be rejected.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local X25519 = RoCha.Crypto.X25519

	local secretKey = getSecretSeed() -- 32 bytes kept private
	local publicKey = X25519.scalarMult(secretKey, X25519.basePoint())
	print(buffer.len(publicKey)) -- 32
	```

	@param scalar Bytes -- 32-byte scalar (clamped internally; not modified).
	@param uCoordinate Bytes -- 32-byte little-endian u-coordinate.
	@return buffer -- 32-byte output u-coordinate.
]=]
function X25519.scalarMult(scalar: Bytes, uCoordinate: Bytes): buffer
	local scalarBytes = Bytes.clone(require32(scalar, "X25519 scalar"))
	local uBytes = Bytes.clone(require32(uCoordinate, "X25519 u-coordinate"))
	-- decodeScalar25519
	buffer.writeu8(scalarBytes, 0, bit32.band(buffer.readu8(scalarBytes, 0), 248))
	buffer.writeu8(scalarBytes, 31, bit32.band(buffer.readu8(scalarBytes, 31), 127))
	buffer.writeu8(scalarBytes, 31, bit32.bor(buffer.readu8(scalarBytes, 31), 64))
	-- decodeUCoordinate: mask the most significant bit for Curve25519.
	buffer.writeu8(uBytes, 31, bit32.band(buffer.readu8(uBytes, 31), 127))

	local x1 = Field.fromBytes(uBytes)
	local x2 = Field.one()
	local z2 = Field.zero()
	local x3 = x1
	local z3 = Field.one()
	local swap = 0

	for t = 254, 0, -1 do
		local bit = bit32.band(bit32.rshift(buffer.readu8(scalarBytes, t // 8), t % 8), 1)
		swap = bit32.bxor(swap, bit)
		if swap == 1 then
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		end
		swap = bit

		local a = Field.add(x2, z2)
		local aa = Field.square(a)
		local b = Field.sub(x2, z2)
		local bb = Field.square(b)
		local e = Field.sub(aa, bb)
		local c = Field.add(x3, z3)
		local d = Field.sub(x3, z3)
		local da = Field.mul(d, a)
		local cb = Field.mul(c, b)
		x3 = Field.square(Field.add(da, cb))
		z3 = Field.mul(x1, Field.square(Field.sub(da, cb)))
		x2 = Field.mul(aa, bb)
		z2 = Field.mul(e, Field.add(aa, Field.mulSmall(e, A24)))
	end

	if swap == 1 then
		x2, x3 = x3, x2
		z2, z3 = z3, z2
	end

	local result = Field.mul(x2, Field.invert(z2))
	return Field.toBytes(result)
end

--[=[
	Derives an X25519 key pair from a 32-byte seed. `secretKey` is a fresh copy
	of the seed; clamping happens inside `scalarMult`, so passing either the
	seed or a clamped scalar produces the same shared secret. Keep `secretKey`
	private.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local X25519 = RoCha.Crypto.X25519

	local alice = X25519.keyPairFromSeed(getSecretSeed()) -- 32-byte seed
	local bob = X25519.keyPairFromSeed(getSecretSeed()) -- different 32-byte seed

	local shared = X25519.sharedSecret(alice.secretKey, bob.publicKey)
	local same = X25519.sharedSecret(bob.secretKey, alice.publicKey)
	print(buffer.tostring(shared) == buffer.tostring(same)) -- true
	```

	@param seed Bytes -- 32 bytes from a trusted random source.
	@return KeyPair -- `{ publicKey, secretKey }`, both 32-byte buffers.
]=]
function X25519.keyPairFromSeed(seed: Bytes): KeyPair
	local seedBytes = require32(seed, "X25519 seed")
	local secretKey = Bytes.clone(seedBytes)
	local publicKey = X25519.scalarMult(secretKey, X25519.basePoint())
	return table.freeze({
		publicKey = publicKey,
		secretKey = secretKey,
	})
end

--[=[
	Computes an X25519 shared secret and rejects the all-zero output that
	results from low-order public keys (RFC 7748 §6.1). Throws if the public key
	is such a point or if either argument is not 32 bytes.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local X25519 = RoCha.Crypto.X25519

	local alice = X25519.keyPairFromSeed(getSecretSeed()) -- 32-byte seed
	local bob = X25519.keyPairFromSeed(getSecretSeed()) -- 32-byte seed
	local shared = X25519.sharedSecret(alice.secretKey, bob.publicKey)
	print(buffer.len(shared)) -- 32

	local ok = pcall(X25519.sharedSecret, alice.secretKey, buffer.create(32))
	print(ok) -- false: all-zero shared secret rejected
	```

	@param secretKey Bytes -- 32-byte local private key or seed.
	@param publicKey Bytes -- 32-byte peer public key.
	@return buffer -- 32-byte shared secret guaranteed not to be all zero.
]=]
function X25519.sharedSecret(secretKey: Bytes, publicKey: Bytes): buffer
	local result = X25519.scalarMult(secretKey, publicKey)
	local combined = 0
	for index = 0, 31 do
		combined = bit32.bor(combined, buffer.readu8(result, index))
	end
	if combined == 0 then
		error("X25519.sharedSecret rejected an all-zero shared secret (low-order public key)", 0)
	end
	return result
end

table.freeze(X25519)
return X25519
