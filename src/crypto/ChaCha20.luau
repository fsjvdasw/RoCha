--!strict
-- Internal ChaCha20 stream cipher (RFC 8439).

local ChaCha20 = {}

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

local bit32 = bit32
local bxor = bit32.bxor
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift
local MOD = 4294967296

local CONSTANTS = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }

local function rotl(value: number, bits: number): number
	return bor(lshift(value, bits), rshift(value, 32 - bits))
end

local function quarterRound(x: { number }, a: number, b: number, c: number, d: number)
	x[a] = (x[a] + x[b]) % MOD
	x[d] = rotl(bxor(x[d], x[a]), 16)
	x[c] = (x[c] + x[d]) % MOD
	x[b] = rotl(bxor(x[b], x[c]), 12)
	x[a] = (x[a] + x[b]) % MOD
	x[d] = rotl(bxor(x[d], x[a]), 8)
	x[c] = (x[c] + x[d]) % MOD
	x[b] = rotl(bxor(x[b], x[c]), 7)
end

local function validateCounter(counter: number)
	if
		type(counter) ~= "number"
		or counter ~= counter
		or counter < 0
		or counter > 0xFFFFFFFF
		or counter % 1 ~= 0
	then
		error("ChaCha20 counter must be an integer in [0, 4294967295]", 0)
	end
end

-- Generates one 64-byte ChaCha20 keystream block (internal).
-- key: 32 bytes, nonce: 12 bytes, counter: 32-bit block counter.
-- Returns 64 bytes of keystream.
function ChaCha20.block(key: buffer, nonce: buffer, counter: number): buffer
	if buffer.len(key) ~= 32 then
		error("ChaCha20 key must be 32 bytes", 0)
	end
	if buffer.len(nonce) ~= 12 then
		error("ChaCha20 nonce must be 12 bytes", 0)
	end
	validateCounter(counter)

	local state = table.create(16, 0)
	state[1] = CONSTANTS[1]
	state[2] = CONSTANTS[2]
	state[3] = CONSTANTS[3]
	state[4] = CONSTANTS[4]
	for index = 0, 7 do
		state[5 + index] = Bytes.readU32LE(key, index * 4)
	end
	state[13] = counter
	for index = 0, 2 do
		state[14 + index] = Bytes.readU32LE(nonce, index * 4)
	end

	local working = table.clone(state)
	for _ = 1, 10 do
		-- Column rounds
		quarterRound(working, 1, 5, 9, 13)
		quarterRound(working, 2, 6, 10, 14)
		quarterRound(working, 3, 7, 11, 15)
		quarterRound(working, 4, 8, 12, 16)
		-- Diagonal rounds
		quarterRound(working, 1, 6, 11, 16)
		quarterRound(working, 2, 7, 12, 13)
		quarterRound(working, 3, 8, 9, 14)
		quarterRound(working, 4, 5, 10, 15)
	end

	local out = buffer.create(64)
	for index = 0, 15 do
		local word = (working[index + 1] + state[index + 1]) % MOD
		Bytes.writeU32LE(out, index * 4, word)
	end
	return out
end

-- XORs `input` with the ChaCha20 keystream starting at block `counter` (internal).
function ChaCha20.xor(key: buffer, nonce: buffer, counter: number, input: buffer): buffer
	validateCounter(counter)
	local length = buffer.len(input)
	local out = buffer.create(length)
	local offset = 0
	local blockCounter = counter
	while offset < length do
		local block = ChaCha20.block(key, nonce, blockCounter)
		local chunk = math.min(64, length - offset)
		for index = 0, chunk - 1 do
			buffer.writeu8(
				out,
				offset + index,
				bit32.bxor(buffer.readu8(input, offset + index), buffer.readu8(block, index))
			)
		end
		offset += chunk
		if blockCounter >= 0xFFFFFFFF and offset < length then
			error("ChaCha20 counter would overflow 32 bits", 0)
		end
		blockCounter += 1
	end
	return out
end

return ChaCha20
