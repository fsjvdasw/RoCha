--!strict
--[=[
	Deterministic ChaCha20-based byte generator seeded only by caller-supplied
	entropy.

	Roblox does not document a cryptographically secure random source: the
	documentation describes `math.random`, `Random.new`, and
	`HttpService:GenerateGUID` as pseudo-random or unique-ID generators. RoCha
	does not fake a CSPRNG from those APIs. `Random.create` therefore has **no
	default entropy provider**; the caller must supply 32 bytes from a trusted
	external source. Do not use this generator as a replacement for that
	entropy source.

	@class Random
]=]
local Random = {}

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
local Sha256 = load("Sha256")
local ChaCha20 = load("ChaCha20")

export type Bytes = buffer | string

export type EntropyProvider = (byteLength: number) -> Bytes

export type Generator = {
	bytes: (self: Generator, byteLength: number) -> buffer,
}

local MAX_COUNTER = 4294967296
local DOMAIN = buffer.fromstring("RoCha.Random.v1")

--[=[
	Creates a deterministic byte generator from a 32-byte seed returned by
	`entropyProvider(32)`.

	Security requirements on the caller:
	- `entropyProvider` must return 32 bytes from a trusted, secret, and unique
	  entropy source. If the same 32 bytes are supplied twice, both generators
	  produce the same stream, so never reuse a seed.
	- The provider may return a buffer or string of exactly 32 bytes. Errors and
	  wrong lengths are rejected.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Random = RoCha.Crypto.Random

	local function entropyProvider(byteLength)
		assert(byteLength == 32)
		return getTrustedEntropy(32) -- 32 bytes from a trusted source; not math.random
	end

	local generator = Random.create(entropyProvider)
	local token = generator:bytes(16)
	print(buffer.len(token)) -- 16
	```

	@param entropyProvider EntropyProvider -- Function called once as `entropyProvider(32)` returning 32 bytes.
	@return Generator -- Object with `bytes(byteLength)` returning a buffer of random bytes.
]=]
function Random.create(entropyProvider: EntropyProvider): Generator
	if type(entropyProvider) ~= "function" then
		error(
			"Random.create requires an entropyProvider function; RoCha does not provide a default CSPRNG",
			0
		)
	end
	local ok, provided = pcall(entropyProvider, 32)
	if not ok then
		error(`Random entropyProvider failed: {tostring(provided)}`, 0)
	end
	local seed = Bytes.toBuffer(provided, "Random entropyProvider result")
	if buffer.len(seed) ~= 32 then
		error(`Random entropyProvider must return exactly 32 bytes, got {buffer.len(seed)}`, 0)
	end
	local seedCopy = Bytes.clone(seed)
	local key = Sha256.hash(Bytes.concat({ DOMAIN, seedCopy }))
	local nonce = buffer.create(12) -- Zero nonce; the key is used only for this stream.
	local counter = 0

	local generator: Generator = {
		bytes = function(_self: Generator, byteLength: number): buffer
			if
				type(byteLength) ~= "number"
				or byteLength ~= byteLength
				or byteLength < 0
				or byteLength % 1 ~= 0
			then
				error("Random bytes byteLength must be a non-negative integer", 0)
			end
			if byteLength == 0 then
				return buffer.create(0)
			end
			local out = buffer.create(byteLength)
			local offset = 0
			while offset < byteLength do
				if counter >= MAX_COUNTER then
					error("Random generator exhausted after 256 GiB of output", 0)
				end
				local block = ChaCha20.block(key, nonce, counter)
				counter += 1
				local chunk = math.min(64, byteLength - offset)
				for index = 0, chunk - 1 do
					buffer.writeu8(out, offset + index, buffer.readu8(block, index))
				end
				offset += chunk
			end
			return out
		end,
	}
	return table.freeze(generator)
end

table.freeze(Random)
return Random
