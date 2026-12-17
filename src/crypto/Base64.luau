--!strict
--[=[
	Strict RFC 4648 Base64 (standard alphabet, padded, no whitespace).

	@class Base64
]=]
local Base64 = {}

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

local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local PAD = 61 -- "="

local DECODE = table.create(256, -1) :: { [number]: number }
for index = 1, 64 do
	DECODE[string.byte(ALPHABET, index)] = index - 1
end

--[=[
	Encodes a buffer or string as standard padded Base64.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Base64 = RoCha.Crypto.Base64

	print(Base64.encode("RoCha")) -- "Um9DaGE="
	print(Base64.encode(buffer.fromstring("RoCha"))) -- "Um9DaGE="
	print(Base64.encode("")) -- ""
	```

	@param input Bytes -- Raw bytes to encode.
	@return string -- Base64 text, without line breaks.
]=]
function Base64.encode(input: Bytes): string
	local data = Bytes.toBuffer(input, "Base64.encode input")
	local length = buffer.len(data)
	if length == 0 then
		return ""
	end
	local out = table.create((length + 2) // 3)
	local outIndex = 0
	local offset = 0
	while offset < length do
		local b0 = buffer.readu8(data, offset)
		local b1 = if offset + 1 < length then buffer.readu8(data, offset + 1) else nil
		local b2 = if offset + 2 < length then buffer.readu8(data, offset + 2) else nil
		local c1 = (b0 // 4) + 1
		local c2 = ((b0 % 4) * 16 + (if b1 ~= nil then b1 // 16 else 0)) + 1
		outIndex += 1
		out[outIndex] = string.sub(ALPHABET, c1, c1)
		outIndex += 1
		out[outIndex] = string.sub(ALPHABET, c2, c2)
		if b1 == nil then
			outIndex += 1
			out[outIndex] = "="
			outIndex += 1
			out[outIndex] = "="
		else
			local c3 = ((b1 % 16) * 4 + (if b2 ~= nil then b2 // 64 else 0)) + 1
			outIndex += 1
			out[outIndex] = string.sub(ALPHABET, c3, c3)
			if b2 == nil then
				outIndex += 1
				out[outIndex] = "="
			else
				local c4 = (b2 % 64) + 1
				outIndex += 1
				out[outIndex] = string.sub(ALPHABET, c4, c4)
			end
		end
		offset += 3
	end
	return table.concat(out)
end

local function charValue(byte: number, position: number): number
	local value = if byte < 256 then DECODE[byte] else -1
	if value == nil or value < 0 then
		error(`Base64.decode: invalid character at position {position}`, 0)
	end
	return value
end

--[=[
	Decodes strict standard Base64 into a buffer. Whitespace, URL-safe
	characters, non-canonical trailing bits, and misplaced or excessive padding
	are rejected.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Base64 = RoCha.Crypto.Base64

	local bytes = Base64.decode("Um9DaGE=")
	print(buffer.tostring(bytes)) -- "RoCha"
	local ok = pcall(Base64.decode, "Um9DaGE") -- missing padding
	print(ok) -- false
	```

	@param text string -- Base64 text whose length is a multiple of 4.
	@return buffer -- Decoded bytes.
]=]
function Base64.decode(text: string): buffer
	if type(text) ~= "string" then
		error(`Base64.decode text must be a string, got {typeof(text)}`, 0)
	end
	local length = #text
	if length % 4 ~= 0 then
		error("Base64.decode: invalid length; input must be a multiple of 4 characters", 0)
	end
	if length == 0 then
		return buffer.create(0)
	end
	local groupCount = length // 4
	local out = buffer.create(groupCount * 3)
	local outOffset = 0

	for group = 0, groupCount - 1 do
		local base = group * 4
		local c1 = string.byte(text, base + 1)
		local c2 = string.byte(text, base + 2)
		local c3 = string.byte(text, base + 3)
		local c4 = string.byte(text, base + 4)
		local isLast = group == groupCount - 1

		if c1 == PAD or c2 == PAD then
			error(`Base64.decode: misplaced padding at position {base + 1}`, 0)
		end
		local padCount = 0
		if c3 == PAD and c4 == PAD then
			padCount = 2
		elseif c3 == PAD then
			error(`Base64.decode: misplaced padding at position {base + 3}`, 0)
		elseif c4 == PAD then
			padCount = 1
		end
		if padCount > 0 and not isLast then
			error(`Base64.decode: padding is only allowed in the final group`, 0)
		end

		local v1 = charValue(c1, base + 1)
		local v2 = charValue(c2, base + 2)
		if padCount == 2 then
			if v2 % 16 ~= 0 then
				error("Base64.decode: non-canonical trailing bits before padding", 0)
			end
			buffer.writeu8(out, outOffset, v1 * 4 + v2 // 16)
			outOffset += 1
		else
			local v3 = charValue(c3, base + 3)
			if padCount == 1 then
				if v3 % 4 ~= 0 then
					error("Base64.decode: non-canonical trailing bits before padding", 0)
				end
				buffer.writeu8(out, outOffset, v1 * 4 + v2 // 16)
				buffer.writeu8(out, outOffset + 1, (v2 % 16) * 16 + v3 // 4)
				outOffset += 2
			else
				local v4 = charValue(c4, base + 4)
				buffer.writeu8(out, outOffset, v1 * 4 + v2 // 16)
				buffer.writeu8(out, outOffset + 1, (v2 % 16) * 16 + v3 // 4)
				buffer.writeu8(out, outOffset + 2, (v3 % 4) * 64 + v4)
				outOffset += 3
			end
		end
	end

	return Bytes.slice(out, 0, outOffset)
end

table.freeze(Base64)
return Base64
