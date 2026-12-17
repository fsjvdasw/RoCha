--!strict
-- Internal counter-based nonce generator for the AEAD sealers.

local NonceSequence = {}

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

local MAX_COUNTER = 4294967296

-- `prefix` must be 8 bytes. Returns a function producing
-- `prefix || uint32be(counter)` for counters 0 through 2^32 - 1.
function NonceSequence.new(prefix: buffer): () -> buffer
	if buffer.len(prefix) ~= 8 then
		error("Nonce prefix must be 8 bytes", 0)
	end
	local storedPrefix = Bytes.clone(prefix)
	local counter = 0
	return function(): buffer
		if counter >= MAX_COUNTER then
			error("Nonce sequence exhausted after 2^32 messages; rotate the key and prefix", 0)
		end
		local nonce = buffer.create(12)
		buffer.copy(nonce, 0, storedPrefix, 0, 8)
		Bytes.writeU32BE(nonce, 8, counter)
		counter += 1
		return nonce
	end
end

return NonceSequence
