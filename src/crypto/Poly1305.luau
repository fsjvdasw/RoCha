--!strict
-- Internal Poly1305 authenticator (RFC 8439) using ten 13-bit limbs.

local Poly1305 = {}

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

local BASE = 8192
local LIMB_COUNT = 10

local function bytesToLimbs(data: buffer, offset: number, length: number): { number }
	local limbs = table.create(LIMB_COUNT, 0)
	local acc = 0
	local bits = 0
	local limbIndex = 0
	for index = offset, offset + length - 1 do
		acc += buffer.readu8(data, index) * (2 ^ bits)
		bits += 8
		while bits >= 13 do
			if limbIndex < LIMB_COUNT then
				limbs[limbIndex + 1] += acc % BASE
			end
			acc = math.floor(acc / BASE)
			bits -= 13
			limbIndex += 1
		end
	end
	if bits > 0 and limbIndex < LIMB_COUNT then
		limbs[limbIndex + 1] += acc
	end
	return limbs
end

local function normalize(limbs: { number })
	while true do
		local anyCarry = false
		for index = 1, LIMB_COUNT do
			local value = limbs[index]
			local carry = math.floor(value / BASE)
			if carry ~= 0 then
				anyCarry = true
				limbs[index] = value - carry * BASE
				if index < LIMB_COUNT then
					limbs[index + 1] += carry
				else
					limbs[1] += carry * 5
				end
			end
		end
		if not anyCarry then
			break
		end
	end
end

local function multiplyByR(h: { number }, r: { number })
	local out = table.create(LIMB_COUNT, 0)
	for i = 1, LIMB_COUNT do
		local hi = h[i]
		if hi ~= 0 then
			for j = 1, LIMB_COUNT do
				local degree = (i - 1) + (j - 1)
				local product = hi * r[j]
				if degree >= LIMB_COUNT then
					out[degree - LIMB_COUNT + 1] += product * 5
				else
					out[degree + 1] += product
				end
			end
		end
	end
	normalize(out)
	return out
end

-- Reduces h modulo 2^130 - 5, adds s, and returns the low 128 bits as bytes.
local function finish(h: { number }, s: buffer): buffer
	local g = table.create(LIMB_COUNT, 0)
	local carry = 5
	for index = 1, LIMB_COUNT do
		local value = h[index] + carry
		if value >= BASE then
			value -= BASE
			carry = 1
		else
			carry = 0
		end
		g[index] = value
	end
	if carry == 1 then
		-- h + 5 overflowed 130 bits, so h >= p and h - p equals g.
		for index = 1, LIMB_COUNT do
			h[index] = g[index]
		end
	end

	local out = buffer.create(16)
	local acc = 0
	local bits = 0
	local byteIndex = 0
	for index = 1, LIMB_COUNT do
		acc += h[index] * (2 ^ bits)
		bits += 13
		while bits >= 8 do
			if byteIndex < 16 then
				buffer.writeu8(out, byteIndex, acc % 256)
			end
			acc = math.floor(acc / 256)
			bits -= 8
			byteIndex += 1
		end
	end

	local sumCarry = 0
	for index = 0, 15 do
		local sum = buffer.readu8(out, index) + buffer.readu8(s, index) + sumCarry
		buffer.writeu8(out, index, sum % 256)
		sumCarry = math.floor(sum / 256)
	end
	return out
end

-- Computes a 16-byte Poly1305 tag (internal).
-- key: 32-byte one-time key (clamped r followed by pad s); message: bytes.
function Poly1305.compute(key: buffer, message: buffer): buffer
	if buffer.len(key) ~= 32 then
		error("Poly1305 key must be 32 bytes", 0)
	end
	local rBytes = Bytes.clone(Bytes.slice(key, 0, 16))
	local s = Bytes.slice(key, 16, 16)
	buffer.writeu8(rBytes, 3, bit32.band(buffer.readu8(rBytes, 3), 15))
	buffer.writeu8(rBytes, 7, bit32.band(buffer.readu8(rBytes, 7), 15))
	buffer.writeu8(rBytes, 11, bit32.band(buffer.readu8(rBytes, 11), 15))
	buffer.writeu8(rBytes, 15, bit32.band(buffer.readu8(rBytes, 15), 15))
	buffer.writeu8(rBytes, 4, bit32.band(buffer.readu8(rBytes, 4), 252))
	buffer.writeu8(rBytes, 8, bit32.band(buffer.readu8(rBytes, 8), 252))
	buffer.writeu8(rBytes, 12, bit32.band(buffer.readu8(rBytes, 12), 252))
	local r = bytesToLimbs(rBytes, 0, 16)

	local h = table.create(LIMB_COUNT, 0)
	local length = buffer.len(message)
	local offset = 0
	while offset < length do
		local remaining = length - offset
		local block = buffer.create(16)
		if remaining >= 16 then
			buffer.copy(block, 0, message, offset, 16)
			local parsed = bytesToLimbs(block, 0, 16)
			h[10] += 2048 -- 2^128
			for index = 1, LIMB_COUNT do
				h[index] += parsed[index]
			end
			offset += 16
		else
			if remaining > 0 then
				buffer.copy(block, 0, message, offset, remaining)
			end
			buffer.writeu8(block, remaining, 1)
			local parsed = bytesToLimbs(block, 0, 16)
			for index = 1, LIMB_COUNT do
				h[index] += parsed[index]
			end
			offset += remaining
		end
		h = multiplyByR(h, r)
	end

	normalize(h)
	return finish(h, s)
end

return Poly1305
