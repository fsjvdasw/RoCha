--!strict
-- Optional Crypto micro-benchmark. Run with:
--   lune run tests/bench.luau
--
-- This runs in Lune's interpreter. It does not measure Roblox's native code
-- generation, which only exists in the Roblox engine; no RoCha module enables
-- `--!native` because a measured benefit in Roblox has not been established.

local RoCha = require("../src/RoCha")
local Crypto = RoCha.Crypto

local Base64 = Crypto.Base64
local Sha256 = Crypto.Sha256
local Hkdf = Crypto.Hkdf
local Random = Crypto.Random
local ChaCha20Poly1305 = Crypto.ChaCha20Poly1305
local Aes256Gcm = Crypto.Aes256Gcm
local Ed25519 = Crypto.Ed25519
local X25519 = Crypto.X25519

local last: any = nil

local function repeatBuffer(pattern: string, times: number): buffer
	local unit = buffer.fromstring(pattern)
	local unitLength = buffer.len(unit)
	local out = buffer.create(unitLength * times)
	for index = 0, times - 1 do
		buffer.copy(out, index * unitLength, unit, 0, unitLength)
	end
	return out
end

local function measure(name: string, iterations: number, bytesPerOp: number?, fn: () -> ())
	fn() -- warm-up
	local start = os.clock()
	for _ = 1, iterations do
		fn()
	end
	local elapsed = os.clock() - start
	local milliseconds = elapsed * 1000
	local opsPerSecond = if elapsed > 0 then iterations / elapsed else 0
	if bytesPerOp ~= nil and elapsed > 0 then
		local mebibytesPerSecond = (iterations * bytesPerOp) / elapsed / (1024 * 1024)
		print(
			string.format(
				"%-32s %6d ops %9.2f ms %11.0f ops/s %8.2f MiB/s",
				name,
				iterations,
				milliseconds,
				opsPerSecond,
				mebibytesPerSecond
			)
		)
	else
		print(
			string.format(
				"%-32s %6d ops %9.2f ms %11.0f ops/s",
				name,
				iterations,
				milliseconds,
				opsPerSecond
			)
		)
	end
end

local function main()
	-- Fixed public benchmark inputs. They are not secret and must never be
	-- used outside this timing script.
	local key = buffer.fromstring("RoCha bench key - not a secret!!")
	local nonce = buffer.fromstring("bench-nonce!")
	local aad = buffer.fromstring("benchmark-aad")
	local payload = repeatBuffer("RoCha benchmark payload 0123456789abcdef\n", 100) -- 4100 bytes
	local payloadLength = buffer.len(payload)
	local encodedPayload = Base64.encode(payload)
	local hashPayload = repeatBuffer("RoCha benchmark payload 0123456789abcdef\n", 1600) -- 65,600 bytes
	local hashPayloadLength = buffer.len(hashPayload)

	local chachaSealed = ChaCha20Poly1305.encrypt(key, nonce, payload, aad)
	local aesSealed = Aes256Gcm.encrypt(key, nonce, payload, aad)
	local edSeed = buffer.fromstring("0123456789abcdef0123456789abcdef")
	local edKeys = Ed25519.keyPairFromSeed(edSeed)
	local edMessage = "RoCha Ed25519 benchmark message"
	local edSignature = Ed25519.sign(edMessage, edKeys.secretKey)
	local alice = X25519.keyPairFromSeed(edSeed)
	local bob = X25519.keyPairFromSeed(buffer.fromstring("fedcba9876543210fedcba9876543210"))
	local entropySeed = buffer.fromstring("RoCha benchmark entropy seed!!!!") -- 32 bytes
	local generator = Random.create(function(_byteLength: number)
		return entropySeed
	end)

	print("RoCha Crypto micro-benchmark (Lune interpreter; not Roblox native codegen)")
	print(
		string.format(
			"payload = %d bytes, hash payload = %d bytes",
			payloadLength,
			hashPayloadLength
		)
	)
	print("")

	measure("Base64.encode", 200, payloadLength, function()
		last = Base64.encode(payload)
	end)
	measure("Base64.decode", 200, payloadLength, function()
		last = Base64.decode(encodedPayload)
	end)
	measure("Sha256.hash", 40, hashPayloadLength, function()
		last = Sha256.hash(hashPayload)
	end)
	measure("Sha256.hex", 20, hashPayloadLength, function()
		last = Sha256.hex(hashPayload)
	end)
	measure("Hkdf.derive(32)", 100, nil, function()
		last = Hkdf.derive("input key material", "benchmark salt", "benchmark context", 32)
	end)
	measure("Random.create", 50, nil, function()
		last = Random.create(function(_byteLength: number)
			return entropySeed
		end)
	end)
	measure("Random.bytes(1024)", 100, 1024, function()
		last = generator:bytes(1024)
	end)
	measure("ChaCha20Poly1305.encrypt", 50, payloadLength, function()
		last = ChaCha20Poly1305.encrypt(key, nonce, payload, aad)
	end)
	measure("ChaCha20Poly1305.decrypt", 50, payloadLength, function()
		last = ChaCha20Poly1305.decrypt(key, nonce, chachaSealed.ciphertext, chachaSealed.tag, aad)
	end)
	measure("Aes256Gcm.encrypt", 20, payloadLength, function()
		last = Aes256Gcm.encrypt(key, nonce, payload, aad)
	end)
	measure("Aes256Gcm.decrypt", 20, payloadLength, function()
		last = Aes256Gcm.decrypt(key, nonce, aesSealed.ciphertext, aesSealed.tag, aad)
	end)
	measure("Ed25519.sign", 10, nil, function()
		last = Ed25519.sign(edMessage, edKeys.secretKey)
	end)
	measure("Ed25519.verify", 10, nil, function()
		last = Ed25519.verify(edSignature, edMessage, edKeys.publicKey)
	end)
	measure("X25519.sharedSecret", 10, nil, function()
		last = X25519.sharedSecret(alice.secretKey, bob.publicKey)
	end)

	if type(last) ~= "buffer" then
		error("benchmark sink was not populated")
	end
	print("")
	print("Benchmark complete.")
end

main()
