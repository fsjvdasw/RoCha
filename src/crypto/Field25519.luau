--!strict
-- Internal prime-field arithmetic modulo p = 2^255 - 19.
--
-- Elements are 16 little-endian 16-bit limbs (radix 2^16). Since
-- 2^256 = 38 (mod p), a carry out of the top limb wraps around multiplied
-- by 38. Limbs are kept in [0, 65536) after every operation, and values are
-- only fully reduced to the canonical range [0, p) for serialization and
-- comparison.

local Field = {}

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

export type Element = { number }

local LIMBS = 16
local BASE = 65536
local WRAP = 38

-- p = 2^255 - 19, in 16 little-endian 16-bit limbs.
local P: Element = table.create(LIMBS, 0xffff)
P[1] = 0xffed
P[16] = 0x7fff

local function bytesToLimbs(bytes: buffer): Element
	local limbs = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		local offset = (index - 1) * 2
		limbs[index] = buffer.readu8(bytes, offset) + buffer.readu8(bytes, offset + 1) * 256
	end
	return limbs
end

-- sqrt(-1) mod p, little-endian 32 bytes.
local SQRT_M1 =
	bytesToLimbs(Bytes.fromHex("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"))

-- Edwards curve constant d = -121665 / 121666 mod p, little-endian 32 bytes.
local D =
	bytesToLimbs(Bytes.fromHex("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352"))

local function clone(a: Element): Element
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = a[index]
	end
	return out
end

-- Propagates carries with wraparound. Three fixed passes are enough to bring
-- every limb of the outputs of add/sub/mul/square/mulSmall below 65536.
local function carry(t: Element)
	for _ = 1, 3 do
		local value = 0
		for index = 1, LIMBS do
			local limb = t[index] + value
			value = math.floor(limb / BASE)
			t[index] = limb - value * BASE
		end
		t[1] += value * WRAP
	end
end

-- Conditionally subtracts p once, in constant time with respect to the value.
local function subtractP(t: Element)
	local borrow = 0
	local diff = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		local value = t[index] - P[index] - borrow
		if value < 0 then
			value += BASE
			borrow = 1
		else
			borrow = 0
		end
		diff[index] = value
	end
	for index = 1, LIMBS do
		t[index] = diff[index] + borrow * (t[index] - diff[index])
	end
end

local function canonical(a: Element): Element
	local out = clone(a)
	carry(out)
	subtractP(out)
	subtractP(out)
	return out
end

local function fromLimbsUnchecked(t: Element): Element
	carry(t)
	return t
end

function Field.zero(): Element
	return table.create(LIMBS, 0)
end

function Field.one(): Element
	local out = table.create(LIMBS, 0)
	out[1] = 1
	return out
end

function Field.fromSmall(value: number): Element
	local out = table.create(LIMBS, 0)
	out[1] = value
	carry(out)
	return out
end

-- Parses 32 little-endian bytes and reduces them modulo p. Values in
-- [p, 2^256) are accepted and reduced, matching RFC 7748's requirement to
-- accept non-canonical u-coordinates.
function Field.fromBytes(bytes: buffer): Element
	if buffer.len(bytes) ~= 32 then
		error("Field25519.fromBytes expects exactly 32 bytes", 0)
	end
	local limbs = bytesToLimbs(bytes)
	carry(limbs)
	subtractP(limbs)
	subtractP(limbs)
	return limbs
end

-- Serializes the canonical representative in [0, p) as 32 little-endian bytes.
function Field.toBytes(a: Element): buffer
	local reduced = canonical(a)
	local out = buffer.create(32)
	for index = 1, LIMBS do
		local limb = reduced[index]
		buffer.writeu8(out, (index - 1) * 2, limb % 256)
		buffer.writeu8(out, (index - 1) * 2 + 1, math.floor(limb / 256) % 256)
	end
	return out
end

function Field.add(a: Element, b: Element): Element
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = a[index] + b[index]
	end
	return fromLimbsUnchecked(out)
end

function Field.sub(a: Element, b: Element): Element
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = a[index] - b[index]
	end
	return fromLimbsUnchecked(out)
end

function Field.neg(a: Element): Element
	return Field.sub(Field.zero(), a)
end

function Field.mul(a: Element, b: Element): Element
	local t = table.create(31, 0)
	for i = 1, LIMBS do
		local ai = a[i]
		for j = 1, LIMBS do
			t[i + j - 1] += ai * b[j]
		end
	end
	for index = 17, 31 do
		t[index - 16] += t[index] * WRAP
	end
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = t[index]
	end
	return fromLimbsUnchecked(out)
end

function Field.square(a: Element): Element
	local t = table.create(31, 0)
	for i = 1, LIMBS do
		local ai = a[i]
		t[2 * i - 1] += ai * ai
		for j = i + 1, LIMBS do
			t[i + j - 1] += 2 * ai * a[j]
		end
	end
	for index = 17, 31 do
		t[index - 16] += t[index] * WRAP
	end
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = t[index]
	end
	return fromLimbsUnchecked(out)
end

-- Multiplies by a small non-negative constant (used with 2 and 121665).
function Field.mulSmall(a: Element, constant: number): Element
	local out = table.create(LIMBS, 0)
	for index = 1, LIMBS do
		out[index] = a[index] * constant
	end
	return fromLimbsUnchecked(out)
end

-- Computes a^(p - 2) mod p, the multiplicative inverse for non-zero a.
function Field.invert(a: Element): Element
	-- p - 2 = 2^255 - 21: bits 254..5 are 1, bit 4 is 0, bit 3 is 1,
	-- bit 2 is 0, bit 1 is 1, bit 0 is 1.
	local result = clone(a)
	for bit = 253, 0, -1 do
		result = Field.square(result)
		if bit >= 5 or bit == 3 or bit == 1 or bit == 0 then
			result = Field.mul(result, a)
		end
	end
	return result
end

-- Computes a^((p + 3) / 8) mod p. Since p = 5 (mod 8), this is the candidate
-- square root step. (p + 3) / 8 = 2^252 - 2: bits 251..1 are 1, bit 0 is 0.
function Field.powSqrt(a: Element): Element
	local result = clone(a)
	for bit = 250, 0, -1 do
		result = Field.square(result)
		if bit >= 1 then
			result = Field.mul(result, a)
		end
	end
	return result
end

-- Returns a square root of u / v when one exists, otherwise nil.
function Field.sqrtRatio(u: Element, v: Element): Element?
	local w = Field.mul(u, Field.invert(v))
	local x = Field.powSqrt(w)
	local xSquared = Field.square(x)
	if Field.equal(xSquared, w) then
		return x
	end
	if Field.equal(xSquared, Field.neg(w)) then
		return Field.mul(x, clone(SQRT_M1))
	end
	return nil
end

function Field.isZero(a: Element): boolean
	local reduced = canonical(a)
	for index = 1, LIMBS do
		if reduced[index] ~= 0 then
			return false
		end
	end
	return true
end

function Field.isNegative(a: Element): boolean
	local reduced = canonical(a)
	return reduced[1] % 2 == 1
end

function Field.equal(a: Element, b: Element): boolean
	local left = canonical(a)
	local right = canonical(b)
	for index = 1, LIMBS do
		if left[index] ~= right[index] then
			return false
		end
	end
	return true
end

-- Internal constants used by Edwards-curve code. Returned as fresh tables.
function Field.d(): Element
	return clone(D)
end

function Field.sqrtM1(): Element
	return clone(SQRT_M1)
end

return Field
