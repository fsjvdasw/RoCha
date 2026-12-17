--!strict
-- Internal AES-256 block cipher (FIPS 197), used by AES-256-GCM.
--
-- Exposes only what the GCM construction needs: key expansion and single-block
-- encryption. The S-box and round constants come from FIPS 197.

local Aes256 = {}

export type RoundKeys = { { number } }

local bit32 = bit32
local bxor = bit32.bxor
local band = bit32.band
local lshift = bit32.lshift

local SBOX_HEX = "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
	.. "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
	.. "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
	.. "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
	.. "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
	.. "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
	.. "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
	.. "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"

local SBOX = table.create(256, 0)
for index = 1, 256 do
	SBOX[index] = tonumber(string.sub(SBOX_HEX, (index - 1) * 2 + 1, index * 2), 16) :: number
end

local RCON = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 }

local function subByte(value: number): number
	return SBOX[value + 1]
end

-- Expands a 32-byte key into 15 round keys, each 16 bytes in AES state order
-- (column-major: state[4 * column + row]).
function Aes256.expandKey(key: buffer): RoundKeys
	if buffer.len(key) ~= 32 then
		error("Aes256.expandKey expects a 32-byte key", 0)
	end
	local words: { { number } } = {}
	for index = 0, 59 do
		if index < 8 then
			words[index + 1] = {
				buffer.readu8(key, index * 4),
				buffer.readu8(key, index * 4 + 1),
				buffer.readu8(key, index * 4 + 2),
				buffer.readu8(key, index * 4 + 3),
			}
		else
			local previous = words[index]
			local temp = { previous[1], previous[2], previous[3], previous[4] }
			if index % 8 == 0 then
				-- RotWord, SubWord, then XOR Rcon.
				temp = { subByte(temp[2]), subByte(temp[3]), subByte(temp[4]), subByte(temp[1]) }
				temp[1] = bxor(temp[1], RCON[index // 8])
			elseif index % 8 == 4 then
				temp = { subByte(temp[1]), subByte(temp[2]), subByte(temp[3]), subByte(temp[4]) }
			end
			local older = words[index - 7]
			words[index + 1] = {
				bxor(older[1], temp[1]),
				bxor(older[2], temp[2]),
				bxor(older[3], temp[3]),
				bxor(older[4], temp[4]),
			}
		end
	end
	local roundKeys: RoundKeys = table.create(15)
	for round = 0, 14 do
		local roundKey = table.create(16)
		for column = 0, 3 do
			local word = words[round * 4 + column + 1]
			roundKey[column * 4 + 1] = word[1]
			roundKey[column * 4 + 2] = word[2]
			roundKey[column * 4 + 3] = word[3]
			roundKey[column * 4 + 4] = word[4]
		end
		roundKeys[round + 1] = roundKey
	end
	return roundKeys
end

local function addRoundKey(state: { number }, roundKey: { number })
	for index = 1, 16 do
		state[index] = bxor(state[index], roundKey[index])
	end
end

local function subBytes(state: { number })
	for index = 1, 16 do
		state[index] = SBOX[state[index] + 1]
	end
end

local function shiftRows(state: { number }): { number }
	local out = table.create(16)
	for column = 0, 3 do
		for row = 0, 3 do
			out[column * 4 + row + 1] = state[((column + row) % 4) * 4 + row + 1]
		end
	end
	return out
end

local function xtime(value: number): number
	local doubled = lshift(value, 1)
	if band(value, 0x80) ~= 0 then
		doubled = bxor(doubled, 0x1b)
	end
	return band(doubled, 0xff)
end

local function mixColumns(state: { number })
	for column = 0, 3 do
		local base = column * 4
		local a0 = state[base + 1]
		local a1 = state[base + 2]
		local a2 = state[base + 3]
		local a3 = state[base + 4]
		local total = bxor(bxor(a0, a1), bxor(a2, a3))
		state[base + 1] = bxor(bxor(a0, total), xtime(bxor(a0, a1)))
		state[base + 2] = bxor(bxor(a1, total), xtime(bxor(a1, a2)))
		state[base + 3] = bxor(bxor(a2, total), xtime(bxor(a2, a3)))
		state[base + 4] = bxor(bxor(a3, total), xtime(bxor(a3, a0)))
	end
end

-- Encrypts one 16-byte block from `input` starting at `inputOffset`.
function Aes256.encryptBlock(roundKeys: RoundKeys, input: buffer, inputOffset: number?): buffer
	local offset = inputOffset or 0
	local state = table.create(16)
	for index = 0, 15 do
		state[index + 1] = buffer.readu8(input, offset + index)
	end
	addRoundKey(state, roundKeys[1])
	for round = 2, 14 do
		subBytes(state)
		state = shiftRows(state)
		mixColumns(state)
		addRoundKey(state, roundKeys[round])
	end
	subBytes(state)
	state = shiftRows(state)
	addRoundKey(state, roundKeys[15])
	local out = buffer.create(16)
	for index = 0, 15 do
		buffer.writeu8(out, index, state[index + 1])
	end
	return out
end

return Aes256
