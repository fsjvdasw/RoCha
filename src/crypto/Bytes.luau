--!strict
-- Internal byte and integer helpers shared by RoCha.Crypto modules.

local Bytes = {}

export type Bytes = buffer | string

local U32_MOD = 4294967296

function Bytes.toBuffer(value: any, name: string): buffer
	if type(value) == "buffer" then
		return value
	elseif type(value) == "string" then
		return buffer.fromstring(value)
	end
	error(`{name} must be a buffer or string, got {typeof(value)}`, 0)
end

function Bytes.clone(value: buffer): buffer
	local out = buffer.create(buffer.len(value))
	buffer.copy(out, 0, value, 0, buffer.len(value))
	return out
end

function Bytes.slice(value: buffer, offset: number, length: number?): buffer
	local size = if length ~= nil then length else buffer.len(value) - offset
	local out = buffer.create(size)
	if size > 0 then
		buffer.copy(out, 0, value, offset, size)
	end
	return out
end

function Bytes.concat(parts: { buffer }): buffer
	local total = 0
	for _, part in parts do
		total += buffer.len(part)
	end
	local out = buffer.create(total)
	local offset = 0
	for _, part in parts do
		buffer.copy(out, offset, part, 0, buffer.len(part))
		offset += buffer.len(part)
	end
	return out
end

function Bytes.hex(value: Bytes): string
	local data = Bytes.toBuffer(value, "hex input")
	local parts = table.create(buffer.len(data))
	for index = 0, buffer.len(data) - 1 do
		parts[index + 1] = string.format("%02x", buffer.readu8(data, index))
	end
	return table.concat(parts)
end

function Bytes.fromHex(value: any, name: string?): buffer
	local label = name or "hex string"
	if type(value) ~= "string" then
		error(`{label} must be a string, got {typeof(value)}`, 0)
	end
	if #value % 2 ~= 0 then
		error(`{label} must contain an even number of hex digits`, 0)
	end
	local out = buffer.create(#value // 2)
	for index = 1, #value, 2 do
		local pair = string.sub(value, index, index + 1)
		if string.match(pair, "^[0-9a-fA-F][0-9a-fA-F]$") == nil then
			error(`{label} contains non-hex characters at position {index}`, 0)
		end
		buffer.writeu8(out, (index - 1) // 2, tonumber(pair, 16) :: number)
	end
	return out
end

-- Compares contents without an early exit on the first differing byte.
-- Lengths must match for the result to be true.
function Bytes.equals(a: buffer, b: buffer): boolean
	local length = buffer.len(a)
	if length ~= buffer.len(b) then
		return false
	end
	local diff = 0
	for index = 0, length - 1 do
		diff = bit32.bor(diff, bit32.bxor(buffer.readu8(a, index), buffer.readu8(b, index)))
	end
	return diff == 0
end

function Bytes.readU32BE(data: buffer, offset: number): number
	return buffer.readu8(data, offset) * 16777216
		+ buffer.readu8(data, offset + 1) * 65536
		+ buffer.readu8(data, offset + 2) * 256
		+ buffer.readu8(data, offset + 3)
end

function Bytes.writeU32BE(data: buffer, offset: number, value: number)
	buffer.writeu8(data, offset, math.floor(value / 16777216) % 256)
	buffer.writeu8(data, offset + 1, math.floor(value / 65536) % 256)
	buffer.writeu8(data, offset + 2, math.floor(value / 256) % 256)
	buffer.writeu8(data, offset + 3, value % 256)
end

function Bytes.readU32LE(data: buffer, offset: number): number
	return buffer.readu8(data, offset)
		+ buffer.readu8(data, offset + 1) * 256
		+ buffer.readu8(data, offset + 2) * 65536
		+ buffer.readu8(data, offset + 3) * 16777216
end

function Bytes.writeU32LE(data: buffer, offset: number, value: number)
	buffer.writeu8(data, offset, value % 256)
	buffer.writeu8(data, offset + 1, math.floor(value / 256) % 256)
	buffer.writeu8(data, offset + 2, math.floor(value / 65536) % 256)
	buffer.writeu8(data, offset + 3, math.floor(value / 16777216) % 256)
end

-- Adds two unsigned 32-bit values modulo 2^32.
function Bytes.add32(a: number, b: number): number
	return (a + b) % U32_MOD
end

return Bytes
