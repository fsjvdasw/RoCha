--!strict
-- Public Crypto API tests. Every official vector below is copied from the cited
-- document; tampered-input and validation cases are derived from those tests.

local Harness = require("../harness")
local RoCha = require("../../src/RoCha")

local Crypto = RoCha.Crypto
local Base64 = Crypto.Base64
local Sha256 = Crypto.Sha256
local Hkdf = Crypto.Hkdf
local Random = Crypto.Random
local ChaCha20Poly1305 = Crypto.ChaCha20Poly1305
local Aes256Gcm = Crypto.Aes256Gcm
local Ed25519 = Crypto.Ed25519
local X25519 = Crypto.X25519

local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function fromHex(hex: string): buffer
	if #hex % 2 ~= 0 then
		error("fromHex expects an even number of hex digits", 0)
	end
	local out = buffer.create(#hex // 2)
	for index = 0, #hex // 2 - 1 do
		local byte = tonumber(string.sub(hex, index * 2 + 1, index * 2 + 2), 16)
		if byte == nil then
			error("fromHex received a non-hex character", 0)
		end
		buffer.writeu8(out, index, byte)
	end
	return out
end

local function toHex(bytes: buffer): string
	local parts = table.create(buffer.len(bytes))
	for index = 0, buffer.len(bytes) - 1 do
		parts[index + 1] = string.format("%02x", buffer.readu8(bytes, index))
	end
	return table.concat(parts)
end

local function flipByte(data: buffer, index: number, mask: number?): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data, 0, buffer.len(data))
	buffer.writeu8(out, index, bit32.bxor(buffer.readu8(out, index), mask or 1))
	return out
end

local function byteRange(first: number, last: number): string
	local parts = table.create(last - first + 1)
	for value = first, last do
		parts[value - first + 1] = string.format("%02x", value)
	end
	return table.concat(parts)
end

local function zeroBytes(count: number): buffer
	return buffer.create(count)
end

local function sliceBuffer(data: buffer, offset: number, length: number): buffer
	local out = buffer.create(length)
	buffer.copy(out, 0, data, offset, length)
	return out
end

describe("Crypto namespace", function()
	it("is exposed on RoCha and freezes its namespaces", function()
		expect(typeof(Crypto)).toBe("table")
		expect(table.isfrozen(Crypto)).toBe(true)
		expect(table.isfrozen(RoCha)).toBe(true)
		for _, name in
			{
				"Base64",
				"Sha256",
				"Hkdf",
				"Random",
				"ChaCha20Poly1305",
				"Aes256Gcm",
				"Ed25519",
				"X25519",
			}
		do
			expect(typeof((Crypto :: any)[name])).toBe("table")
			expect(table.isfrozen((Crypto :: any)[name])).toBe(true)
		end
	end)
end)

describe("Crypto.Base64 (RFC 4648 §10 test vectors)", function()
	local vectors: { { string } } = {
		{ "", "" },
		{ "f", "Zg==" },
		{ "fo", "Zm8=" },
		{ "foo", "Zm9v" },
		{ "foob", "Zm9vYg==" },
		{ "fooba", "Zm9vYmE=" },
		{ "foobar", "Zm9vYmFy" },
	}

	it("encodes the RFC 4648 vectors from strings and buffers", function()
		for _, vector in vectors do
			local raw = vector[1]
			local encoded = vector[2]
			expect(Base64.encode(raw)).toBe(encoded)
			expect(Base64.encode(buffer.fromstring(raw))).toBe(encoded)
		end
	end)

	it("decodes the RFC 4648 vectors into exact buffers", function()
		for _, vector in vectors do
			local raw = vector[1]
			local encoded = vector[2]
			expect(Base64.decode(encoded)).toEqual(buffer.fromstring(raw))
		end
	end)

	it("round-trips arbitrary binary buffers", function()
		local allBytes = buffer.create(256)
		for value = 0, 255 do
			buffer.writeu8(allBytes, value, value)
		end
		expect(Base64.decode(Base64.encode(allBytes))).toEqual(allBytes)
		for length = 0, 20 do
			local data = buffer.create(length)
			for index = 0, length - 1 do
				buffer.writeu8(data, index, (index * 37 + 11) % 256)
			end
			expect(Base64.decode(Base64.encode(data))).toEqual(data)
		end
	end)

	it("rejects malformed and non-canonical Base64", function()
		-- Lengths not a multiple of four.
		expect(function()
			Base64.decode("Zg=")
		end).toThrow("multiple of 4")
		expect(function()
			Base64.decode("Zm9vY")
		end).toThrow("multiple of 4")
		-- Whitespace and URL-safe alphabet are not part of strict standard Base64.
		expect(function()
			Base64.decode("Zm9v Yg=")
		end).toThrow("invalid character")
		expect(function()
			Base64.decode("Zm9v\nYg=")
		end).toThrow("invalid character")
		expect(function()
			Base64.decode("-_8A")
		end).toThrow("invalid character")
		expect(function()
			Base64.decode("Zm9!")
		end).toThrow("invalid character")
		-- Padding must be at the end, exactly where needed.
		expect(function()
			Base64.decode("====")
		end).toThrow("padding")
		expect(function()
			Base64.decode("Z===")
		end).toThrow("padding")
		expect(function()
			Base64.decode("Zg=a")
		end).toThrow("padding")
		expect(function()
			Base64.decode("Zg==Zg==")
		end).toThrow("final group")
		-- Non-zero trailing bits are non-canonical encodings of the same bytes.
		expect(function()
			Base64.decode("Zh==")
		end).toThrow("non-canonical")
		expect(function()
			Base64.decode("Zm9=")
		end).toThrow("non-canonical")
	end)

	it("rejects wrong input types", function()
		expect(function()
			Base64.decode(123 :: any)
		end).toThrow("string")
		expect(function()
			Base64.encode(nil :: any)
		end).toThrow("Base64.encode input")
	end)
end)

describe("Crypto.Sha256 (FIPS 180-4 and NIST CAVP SHA256ShortMsg.rsp)", function()
	it("matches the NIST CAVP short-message vectors", function()
		-- CAVP SHA256ShortMsg.rsp, Len = 0.
		expect(Sha256.hex("")).toBe(
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		)
		-- CAVP SHA256ShortMsg.rsp, Len = 24, Msg = b4190e.
		expect(Sha256.hex(fromHex("b4190e"))).toBe(
			"dff2e73091f6c05e528896c4c831b9448653dc2ff043528f6769437bc7b975c2"
		)
	end)

	it("matches the FIPS 180-4 examples", function()
		-- FIPS 180-4 SHA-256 example: "abc".
		expect(toHex(Sha256.hash("abc"))).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		)
		-- FIPS 180-4 SHA-256 example: 56-byte message, two padded blocks.
		expect(Sha256.hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).toBe(
			"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
		)
		expect(buffer.len(Sha256.hash(""))).toBe(32)
		expect(Sha256.hex(fromHex("616263"))).toBe(Sha256.hex("abc"))
	end)

	it("rejects non-byte inputs", function()
		expect(function()
			Sha256.hash(42 :: any)
		end).toThrow("Sha256 message")
		expect(function()
			Sha256.hex(nil :: any)
		end).toThrow("Sha256 message")
	end)
end)

describe("Crypto.Hkdf (RFC 5869 Appendix A test vectors)", function()
	local ikmShort = fromHex(string.rep("0b", 22))

	it("matches Test Case 1 (basic, SHA-256)", function()
		-- RFC 5869 A.1.
		local salt = fromHex("000102030405060708090a0b0c")
		local info = fromHex("f0f1f2f3f4f5f6f7f8f9")
		local prk = Hkdf.extract(salt, ikmShort)
		expect(toHex(prk)).toBe("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
		local okm = Hkdf.expand(prk, info, 42)
		expect(toHex(okm)).toBe(
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
		)
		expect(Hkdf.derive(ikmShort, salt, info, 42)).toEqual(okm)
	end)

	it("matches Test Case 2 (longer inputs and output)", function()
		-- RFC 5869 A.2.
		local ikm = fromHex(byteRange(0x00, 0x4f))
		local salt = fromHex(byteRange(0x60, 0xaf))
		local info = fromHex(byteRange(0xb0, 0xff))
		local prk = Hkdf.extract(salt, ikm)
		expect(toHex(prk)).toBe("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244")
		local okm = Hkdf.derive(ikm, salt, info, 82)
		expect(toHex(okm)).toBe(
			"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
		)
	end)

	it("matches Test Case 3 (zero-length salt and info)", function()
		-- RFC 5869 A.3.
		local prk = Hkdf.extract("", ikmShort)
		expect(toHex(prk)).toBe("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
		local expected =
			"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
		expect(toHex(Hkdf.expand(prk, "", 42))).toBe(expected)
		expect(toHex(Hkdf.expand(prk, nil, 42))).toBe(expected)
		expect(toHex(Hkdf.derive(ikmShort, "", "", 42))).toBe(expected)
		expect(toHex(Hkdf.derive(ikmShort, nil, nil, 42))).toBe(expected)
		expect(Hkdf.extract(nil, ikmShort)).toEqual(Hkdf.extract(zeroBytes(32), ikmShort))
	end)

	it("validates output lengths", function()
		expect(buffer.len(Hkdf.expand(zeroBytes(32), nil, 0))).toBe(0)
		expect(buffer.len(Hkdf.expand(zeroBytes(32), "", 32))).toBe(32)
		-- RFC 5869 permits at most 255 * HashLen = 8160 bytes for SHA-256.
		expect(buffer.len(Hkdf.expand(zeroBytes(32), nil, 8160))).toBe(8160)
		expect(function()
			Hkdf.expand(zeroBytes(32), nil, 8161)
		end).toThrow("8160")
		expect(function()
			Hkdf.expand(zeroBytes(32), nil, -1)
		end).toThrow("non-negative integer")
		expect(function()
			Hkdf.expand(zeroBytes(32), nil, 1.5)
		end).toThrow("non-negative integer")
		expect(function()
			Hkdf.expand(zeroBytes(32), nil, 0 / 0)
		end).toThrow("non-negative integer")
		expect(function()
			Hkdf.expand(zeroBytes(32), nil, "32" :: any)
		end).toThrow("non-negative integer")
		expect(function()
			Hkdf.extract(12 :: any, ikmShort)
		end).toThrow("Hkdf salt")
	end)
end)

-- RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 test vector.
local CHACHA_KEY = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
local CHACHA_NONCE = "070000004041424344454647"
local CHACHA_AAD = "50515253c0c1c2c3c4c5c6c7"
local CHACHA_PLAINTEXT =
	"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
local CHACHA_CIPHERTEXT = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
	.. "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
	.. "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
	.. "3ff4def08e4b7a9de576d26586cec64b6116"
local CHACHA_TAG = "1ae10b594f09e26a7e902ecbd0600691"

describe("Crypto.ChaCha20Poly1305 (RFC 8439 §2.8.2 test vector)", function()
	it("encrypts and decrypts the RFC 8439 AEAD vector", function()
		local key = fromHex(CHACHA_KEY)
		local nonce = fromHex(CHACHA_NONCE)
		local aad = fromHex(CHACHA_AAD)
		local encrypted = ChaCha20Poly1305.encrypt(key, nonce, CHACHA_PLAINTEXT, aad)
		expect(toHex(encrypted.ciphertext)).toBe(CHACHA_CIPHERTEXT)
		expect(toHex(encrypted.tag)).toBe(CHACHA_TAG)
		local decrypted =
			ChaCha20Poly1305.decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad)
		expect(buffer.tostring(decrypted)).toBe(CHACHA_PLAINTEXT)
		-- Buffer inputs and empty AAD / empty plaintext round-trip.
		local emptyAad = ChaCha20Poly1305.encrypt(key, nonce, "", nil)
		expect(buffer.len(emptyAad.ciphertext)).toBe(0)
		expect(buffer.len(emptyAad.tag)).toBe(16)
		expect(
			buffer.tostring(ChaCha20Poly1305.decrypt(key, nonce, emptyAad.ciphertext, emptyAad.tag))
		).toBe("")
		local withBuffer = ChaCha20Poly1305.encrypt(key, nonce, fromHex("00ff10"), fromHex("a1"))
		expect(
			toHex(
				ChaCha20Poly1305.decrypt(
					key,
					nonce,
					withBuffer.ciphertext,
					withBuffer.tag,
					fromHex("a1")
				)
			)
		).toBe("00ff10")
	end)

	it("rejects tampered ciphertext, tag, AAD, nonce, and key", function()
		local key = fromHex(CHACHA_KEY)
		local nonce = fromHex(CHACHA_NONCE)
		local aad = fromHex(CHACHA_AAD)
		local encrypted = ChaCha20Poly1305.encrypt(key, nonce, CHACHA_PLAINTEXT, aad)
		local ciphertext = encrypted.ciphertext
		local tag = encrypted.tag

		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, flipByte(ciphertext, 0), tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, ciphertext, flipByte(tag, 15, 0x80), aad)
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, ciphertext, tag, flipByte(aad, 3))
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, ciphertext, tag, nil)
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(key, flipByte(nonce, 11), ciphertext, tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(flipByte(key, 0), nonce, ciphertext, tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			ChaCha20Poly1305.decrypt(
				key,
				nonce,
				sliceBuffer(ciphertext, 0, buffer.len(ciphertext) - 1),
				tag,
				aad
			)
		end).toThrow("authentication failed")
	end)

	it("validates key, nonce, tag, and prefix lengths", function()
		local key = fromHex(CHACHA_KEY)
		local nonce = fromHex(CHACHA_NONCE)
		local encrypted = ChaCha20Poly1305.encrypt(key, nonce, "x")
		expect(function()
			ChaCha20Poly1305.encrypt(zeroBytes(31), nonce, "x")
		end).toThrow("key must be 32 bytes")
		expect(function()
			ChaCha20Poly1305.encrypt(key, zeroBytes(11), "x")
		end).toThrow("nonce must be 12 bytes")
		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, encrypted.ciphertext, zeroBytes(15))
		end).toThrow("tag must be 16 bytes")
		expect(function()
			ChaCha20Poly1305.decrypt(key, nonce, encrypted.ciphertext, zeroBytes(17))
		end).toThrow("tag must be 16 bytes")
		expect(function()
			ChaCha20Poly1305.encrypt("short" :: any, nonce, "x")
		end).toThrow("key must be 32 bytes")
		expect(function()
			ChaCha20Poly1305.encrypt(key, nonce, 5 :: any)
		end).toThrow("plaintext")
		expect(function()
			ChaCha20Poly1305.sealer(key, zeroBytes(7))
		end).toThrow("noncePrefix must be 8 bytes")
	end)

	it("sealer emits unique prefixed counter nonces and copies key and prefix", function()
		local key = fromHex(CHACHA_KEY)
		local prefix = fromHex("0102030405060708")
		local sealer = ChaCha20Poly1305.sealer(key, prefix)
		expect(table.isfrozen(sealer)).toBe(true)
		-- Mutating the caller's buffers must not affect the sealer.
		buffer.copy(prefix, 0, fromHex("ffffffffffffffff"), 0, 8)
		local originalKey = fromHex(CHACHA_KEY)
		buffer.copy(key, 0, zeroBytes(32), 0, 32)

		local first = sealer:seal("first message")
		expect(toHex(first.nonce)).toBe("010203040506070800000000")
		local second = sealer:seal("first message", "header")
		expect(toHex(second.nonce)).toBe("010203040506070800000001")
		local third = sealer:seal(fromHex("00ff"))
		expect(toHex(third.nonce)).toBe("010203040506070800000002")
		expect(toHex(first.ciphertext)).notToBe(toHex(second.ciphertext))

		expect(
			buffer.tostring(
				ChaCha20Poly1305.decrypt(originalKey, first.nonce, first.ciphertext, first.tag)
			)
		).toBe("first message")
		expect(
			buffer.tostring(
				ChaCha20Poly1305.decrypt(
					originalKey,
					second.nonce,
					second.ciphertext,
					second.tag,
					"header"
				)
			)
		).toBe("first message")
		expect(
			toHex(ChaCha20Poly1305.decrypt(originalKey, third.nonce, third.ciphertext, third.tag))
		).toBe("00ff")
		expect(function()
			ChaCha20Poly1305.decrypt(originalKey, second.nonce, second.ciphertext, second.tag)
		end).toThrow("authentication failed")
	end)
end)

-- NIST CAVP gcmEncryptExtIV256.rsp vectors and the GCM specification's
-- all-zero test case (McGrew & Viega, "The Galois/Counter Mode of Operation").
local GCM_VECTORS = {
	{
		name = "all-zero key, nonce, and 16-byte zero plaintext, no AAD",
		key = string.rep("00", 32),
		nonce = string.rep("00", 12),
		plaintext = string.rep("00", 16),
		aad = "",
		ciphertext = "cea7403d4d606b6e074ec5d3baf39d18",
		tag = "d0d1c8a799996bf0265b98b5d48ab919",
	},
	{
		name = "CAVP gcmEncryptExtIV256.rsp: PTlen=128, AADlen=128",
		key = "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b",
		nonce = "ac93a1a6145299bde902f21a",
		plaintext = "2d71bcfa914e4ac045b2aa60955fad24",
		aad = "1e0889016f67601c8ebea4943bc23ad6",
		ciphertext = "8995ae2e6df3dbf96fac7b7137bae67f",
		tag = "eca5aa77d51d4a0a14d9c51e1da474ab",
	},
	{
		name = "CAVP gcmEncryptExtIV256.rsp: PTlen=256, AADlen=128",
		key = "37ccdba1d929d6436c16bba5b5ff34deec88ed7df3d15d0f4ddf80c0c731ee1f",
		nonce = "5c1b21c8998ed6299006d3f9",
		plaintext = "ad4260e3cdc76bcc10c7b2c06b80b3be948258e5ef20c508a81f51e96a518388",
		aad = "22ed235946235a85a45bc5fad7140bfa",
		ciphertext = "3b335f8b08d33ccdcad228a74700f1007542a4d1e7fc1ebe3f447fe71af29816",
		tag = "1fbf49cc46f458bf6e88f6370975e6d4",
	},
}

describe("Crypto.Aes256Gcm (NIST GCM test vectors)", function()
	it("encrypts and decrypts the official AES-256-GCM vectors", function()
		for _, vector in GCM_VECTORS do
			local key = fromHex(vector.key)
			local nonce = fromHex(vector.nonce)
			local plaintext = fromHex(vector.plaintext)
			local aad = fromHex(vector.aad)
			local encrypted = Aes256Gcm.encrypt(key, nonce, plaintext, aad)
			expect(`{vector.name}: {toHex(encrypted.ciphertext)}`).toBe(
				`{vector.name}: {vector.ciphertext}`
			)
			expect(`{vector.name}: {toHex(encrypted.tag)}`).toBe(`{vector.name}: {vector.tag}`)
			local decrypted =
				Aes256Gcm.decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad)
			expect(toHex(decrypted)).toBe(vector.plaintext)
		end
	end)

	it("round-trips empty, partial-block, and multi-block messages", function()
		local key = fromHex(GCM_VECTORS[2].key)
		local nonce = fromHex(GCM_VECTORS[2].nonce)
		for _, length in { 0, 1, 15, 16, 17, 31, 33, 100 } do
			local data = buffer.create(length)
			for index = 0, length - 1 do
				buffer.writeu8(data, index, (index * 13 + 7) % 256)
			end
			local encrypted = Aes256Gcm.encrypt(key, nonce, data, "aad")
			expect(Aes256Gcm.decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, "aad")).toEqual(
				data
			)
		end
		local empty = Aes256Gcm.encrypt(key, nonce, "", nil)
		expect(buffer.len(empty.ciphertext)).toBe(0)
		expect(buffer.len(empty.tag)).toBe(16)
	end)

	it("rejects tampered ciphertext, tag, AAD, nonce, and key", function()
		local vector = GCM_VECTORS[3]
		local key = fromHex(vector.key)
		local nonce = fromHex(vector.nonce)
		local aad = fromHex(vector.aad)
		local encrypted = Aes256Gcm.encrypt(key, nonce, fromHex(vector.plaintext), aad)
		local ciphertext = encrypted.ciphertext
		local tag = encrypted.tag

		expect(function()
			Aes256Gcm.decrypt(key, nonce, flipByte(ciphertext, 5), tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(key, nonce, ciphertext, flipByte(tag, 0, 0x01), aad)
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(key, nonce, ciphertext, tag, flipByte(aad, 0))
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(key, nonce, ciphertext, tag, nil)
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(key, flipByte(nonce, 0), ciphertext, tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(flipByte(key, 31), nonce, ciphertext, tag, aad)
		end).toThrow("authentication failed")
		expect(function()
			Aes256Gcm.decrypt(
				key,
				nonce,
				sliceBuffer(ciphertext, 0, buffer.len(ciphertext) - 1),
				tag,
				aad
			)
		end).toThrow("authentication failed")
	end)

	it("validates key, nonce, tag, and prefix lengths", function()
		local key = fromHex(GCM_VECTORS[1].key)
		local nonce = fromHex(GCM_VECTORS[1].nonce)
		local encrypted = Aes256Gcm.encrypt(key, nonce, "x")
		expect(function()
			Aes256Gcm.encrypt(zeroBytes(16), nonce, "x")
		end).toThrow("key must be 32 bytes")
		expect(function()
			Aes256Gcm.encrypt(key, zeroBytes(16), "x")
		end).toThrow("nonce must be 12 bytes")
		expect(function()
			Aes256Gcm.decrypt(key, nonce, encrypted.ciphertext, zeroBytes(15))
		end).toThrow("tag must be 16 bytes")
		expect(function()
			Aes256Gcm.decrypt(key, nonce, encrypted.ciphertext, zeroBytes(17))
		end).toThrow("tag must be 16 bytes")
		expect(function()
			Aes256Gcm.encrypt(key, nonce, 12 :: any)
		end).toThrow("plaintext")
		expect(function()
			Aes256Gcm.sealer(key, zeroBytes(9))
		end).toThrow("noncePrefix must be 8 bytes")
	end)

	it("sealer emits unique prefixed counter nonces and copies key and prefix", function()
		local key = fromHex(GCM_VECTORS[3].key)
		local prefix = fromHex("a1a2a3a4a5a6a7a8")
		local sealer = Aes256Gcm.sealer(key, prefix)
		expect(table.isfrozen(sealer)).toBe(true)
		local originalKey = fromHex(GCM_VECTORS[3].key)
		buffer.copy(key, 0, zeroBytes(32), 0, 32)
		buffer.copy(prefix, 0, zeroBytes(8), 0, 8)

		local first = sealer:seal("hello")
		local second = sealer:seal("hello", "meta")
		expect(toHex(first.nonce)).toBe("a1a2a3a4a5a6a7a800000000")
		expect(toHex(second.nonce)).toBe("a1a2a3a4a5a6a7a800000001")
		expect(toHex(first.ciphertext)).notToBe(toHex(second.ciphertext))
		expect(
			buffer.tostring(
				Aes256Gcm.decrypt(originalKey, first.nonce, first.ciphertext, first.tag)
			)
		).toBe("hello")
		expect(
			buffer.tostring(
				Aes256Gcm.decrypt(originalKey, second.nonce, second.ciphertext, second.tag, "meta")
			)
		).toBe("hello")
	end)
end)

describe("Crypto.Random (caller-supplied entropy)", function()
	local SEED_A = string.rep("11", 32)
	local SEED_B = string.rep("22", 32)

	it("has no default entropy provider and validates provider results", function()
		expect(function()
			Random.create(nil :: any)
		end).toThrow("entropyProvider")
		expect(function()
			Random.create("seed" :: any)
		end).toThrow("entropyProvider")
		expect(function()
			Random.create(function()
				return zeroBytes(31)
			end)
		end).toThrow("exactly 32 bytes")
		expect(function()
			Random.create(function()
				return zeroBytes(33)
			end)
		end).toThrow("exactly 32 bytes")
		expect(function()
			Random.create(function()
				return 12345 :: any
			end)
		end).toThrow("Random entropyProvider result")
		expect(function()
			Random.create(function()
				error("no entropy available")
			end)
		end).toThrow("entropyProvider failed")
	end)

	it("calls the provider once with 32 and produces deterministic streams", function()
		local calls = 0
		local requested = -1
		local generator = Random.create(function(byteLength: number): buffer
			calls += 1
			requested = byteLength
			return fromHex(SEED_A)
		end)
		expect(calls).toBe(1)
		expect(requested).toBe(32)
		expect(table.isfrozen(generator)).toBe(true)

		local twin = Random.create(function(): buffer
			return fromHex(SEED_A)
		end)
		local other = Random.create(function(): buffer
			return fromHex(SEED_B)
		end)

		local first = generator:bytes(48)
		expect(buffer.len(first)).toBe(48)
		expect(twin:bytes(48)).toEqual(first)
		expect(other:bytes(48)).notToEqual(first)

		local second = generator:bytes(70)
		local twinSecond = twin:bytes(70)
		expect(buffer.len(second)).toBe(70)
		expect(twinSecond).toEqual(second)
		expect(second).notToEqual(first)
		expect(other:bytes(70)).notToEqual(second)
	end)

	it("accepts a 32-character string seed and validates byteLength", function()
		local generator = Random.create(function(): string
			return string.rep("a", 32)
		end)
		expect(buffer.len(generator:bytes(0))).toBe(0)
		expect(buffer.len(generator:bytes(1))).toBe(1)
		expect(buffer.len(generator:bytes(1000))).toBe(1000)
		for _, bad in { -1, 1.5, 0 / 0, "4", math.huge } do
			expect(function()
				generator:bytes(bad :: any)
			end).toThrow("non-negative integer")
		end
	end)
end)

-- RFC 8032 §7.1 Ed25519 test vectors.
local ED25519_VECTORS = {
	{
		name = "TEST 1 (empty message)",
		seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		publicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		message = "",
		signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
			.. "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
	},
	{
		name = "TEST 2 (1-byte message)",
		seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		publicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		message = "72",
		signature = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
			.. "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
	},
	{
		name = "TEST 3 (2-byte message)",
		seed = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		publicKey = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		message = "af82",
		signature = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
			.. "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
	},
	{
		name = "TEST SHA(abc)",
		seed = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
		publicKey = "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
		message = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
			.. "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
		signature = "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
			.. "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
	},
}

describe("Crypto.Ed25519 (RFC 8032 §7.1 test vectors)", function()
	it("matches every key pair, signature, and verification vector", function()
		for _, vector in ED25519_VECTORS do
			local seed = fromHex(vector.seed)
			local message = fromHex(vector.message)
			local keyPair = Ed25519.keyPairFromSeed(seed)
			expect(table.isfrozen(keyPair)).toBe(true)
			expect(`{vector.name} publicKey: {toHex(keyPair.publicKey)}`).toBe(
				`{vector.name} publicKey: {vector.publicKey}`
			)
			expect(toHex(keyPair.secretKey)).toBe(vector.seed)
			local signature = Ed25519.sign(message, keyPair.secretKey)
			expect(`{vector.name} signature: {toHex(signature)}`).toBe(
				`{vector.name} signature: {vector.signature}`
			)
			expect(
				Ed25519.verify(
					fromHex(vector.signature),
					fromHex(vector.message),
					fromHex(vector.publicKey)
				)
			).toBe(true)
			expect(Ed25519.verify(signature, message, keyPair.publicKey)).toBe(true)
		end
	end)

	it("is deterministic and accepts strings or buffers for message", function()
		local vector = ED25519_VECTORS[2]
		local keyPair = Ed25519.keyPairFromSeed(fromHex(vector.seed))
		local fromBuffer = Ed25519.sign(fromHex(vector.message), keyPair.secretKey)
		local fromString = Ed25519.sign("r", keyPair.secretKey)
		expect(fromString).toEqual(fromBuffer)
		expect(Ed25519.sign(fromHex(vector.message), keyPair.secretKey)).toEqual(fromBuffer)
		expect(Ed25519.verify(fromBuffer, "r", keyPair.publicKey)).toBe(true)
	end)

	it("rejects tampered messages, signatures, and public keys", function()
		local vector = ED25519_VECTORS[2]
		local seed = fromHex(vector.seed)
		local message = fromHex(vector.message)
		local keyPair = Ed25519.keyPairFromSeed(seed)
		local signature = Ed25519.sign(message, keyPair.secretKey)

		expect(Ed25519.verify(signature, "s", keyPair.publicKey)).toBe(false)
		expect(Ed25519.verify(signature, "", keyPair.publicKey)).toBe(false)
		expect(Ed25519.verify(flipByte(signature, 0), message, keyPair.publicKey)).toBe(false)
		expect(Ed25519.verify(flipByte(signature, 31, 0x80), message, keyPair.publicKey)).toBe(
			false
		)
		expect(Ed25519.verify(flipByte(signature, 32), message, keyPair.publicKey)).toBe(false)
		expect(Ed25519.verify(flipByte(signature, 63, 0x80), message, keyPair.publicKey)).toBe(
			false
		)
		expect(Ed25519.verify(signature, message, flipByte(keyPair.publicKey, 0))).toBe(false)
		local otherKey = Ed25519.keyPairFromSeed(fromHex(ED25519_VECTORS[1].seed))
		expect(Ed25519.verify(signature, message, otherKey.publicKey)).toBe(false)
	end)

	it("rejects non-canonical S >= L and malformed point encodings", function()
		local vector = ED25519_VECTORS[1]
		local keyPair = Ed25519.keyPairFromSeed(fromHex(vector.seed))
		local signature = fromHex(vector.signature)

		-- L = 2^252 + 27742317777372353535851937790883648493, little-endian.
		local orderL = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
		local nonCanonicalS = buffer.create(64)
		buffer.copy(nonCanonicalS, 0, signature, 0, 32)
		buffer.copy(nonCanonicalS, 32, fromHex(orderL), 0, 32)
		expect(Ed25519.verify(nonCanonicalS, "", keyPair.publicKey)).toBe(false)
		buffer.writeu8(nonCanonicalS, 32, 0xee)
		expect(Ed25519.verify(nonCanonicalS, "", keyPair.publicKey)).toBe(false)

		-- y = p = 2^255 - 19 is non-canonical (must be < p); all-0xff also has y > p.
		local nonCanonicalP = fromHex("ed" .. string.rep("ff", 30) .. "7f")
		expect(Ed25519.verify(signature, "", nonCanonicalP)).toBe(false)
		expect(Ed25519.verify(signature, "", fromHex(string.rep("ff", 32)))).toBe(false)
		-- Most significant bit set on a non-canonical y.
		local nonCanonicalPWithSign = fromHex("ed" .. string.rep("ff", 30) .. "ff")
		expect(Ed25519.verify(signature, "", nonCanonicalPWithSign)).toBe(false)

		-- x = 0 with the sign bit set: y = 1, bit 255 set.
		local xZeroSignSet = fromHex("01" .. string.rep("00", 30) .. "80")
		expect(Ed25519.verify(signature, "", xZeroSignSet)).toBe(false)
		-- y = 2 has no x satisfying the curve equation.
		local yEqualsTwo = fromHex("02" .. string.rep("00", 31))
		expect(Ed25519.verify(signature, "", yEqualsTwo)).toBe(false)

		-- Non-canonical R encoding inside an otherwise valid signature.
		local badR = flipByte(signature, 0)
		buffer.copy(badR, 0, nonCanonicalP, 0, 32)
		expect(Ed25519.verify(badR, "", keyPair.publicKey)).toBe(false)
		local zeroR = buffer.create(64)
		expect(Ed25519.verify(zeroR, "", keyPair.publicKey)).toBe(false)
	end)

	it("validates seed, secret key, signature, public key, and message parameters", function()
		expect(function()
			Ed25519.keyPairFromSeed(zeroBytes(31))
		end).toThrow("exactly 32 bytes")
		expect(function()
			Ed25519.keyPairFromSeed(zeroBytes(33))
		end).toThrow("exactly 32 bytes")
		expect(function()
			Ed25519.keyPairFromSeed("short" :: any)
		end).toThrow("Ed25519 seed")
		expect(function()
			Ed25519.sign("message", zeroBytes(31))
		end).toThrow("Ed25519 secretKey")
		expect(function()
			Ed25519.sign(123 :: any, zeroBytes(32))
		end).toThrow("Ed25519 message")
		expect(function()
			Ed25519.verify(zeroBytes(63), "", zeroBytes(32))
		end).toThrow("Ed25519 signature")
		expect(function()
			Ed25519.verify(zeroBytes(65), "", zeroBytes(32))
		end).toThrow("Ed25519 signature")
		expect(function()
			Ed25519.verify(zeroBytes(64), "", zeroBytes(31))
		end).toThrow("Ed25519 publicKey")
		expect(function()
			Ed25519.verify(zeroBytes(64), 5 :: any, zeroBytes(32))
		end).toThrow("Ed25519 message")
	end)
end)

-- RFC 7748 §5.2, §6.1, and §5.2 one-iteration vectors.
local X25519_VECTORS = {
	{
		scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
		u = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
		output = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
	},
	{
		scalar = "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
		u = "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
		output = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
	},
}

describe("Crypto.X25519 (RFC 7748 test vectors)", function()
	it("matches the RFC 7748 §5.2 scalar multiplication vectors", function()
		for _, vector in X25519_VECTORS do
			local output = X25519.scalarMult(fromHex(vector.scalar), fromHex(vector.u))
			expect(toHex(output)).toBe(vector.output)
			-- String inputs produce the same result.
			expect(
				X25519.scalarMult(
					buffer.tostring(fromHex(vector.scalar)),
					buffer.tostring(fromHex(vector.u))
				)
			).toEqual(output)
		end
	end)

	it("exposes the base point as a fresh 32-byte buffer", function()
		local base = X25519.basePoint()
		expect(toHex(base)).toBe("09" .. string.rep("00", 31))
		buffer.writeu8(base, 0, 0xff)
		expect(toHex(X25519.basePoint())).toBe("09" .. string.rep("00", 31))
	end)

	it("matches the RFC 7748 §6.1 Diffie-Hellman vectors", function()
		local aliceSeed =
			fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
		local bobSeed = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
		local alice = X25519.keyPairFromSeed(aliceSeed)
		local bob = X25519.keyPairFromSeed(bobSeed)
		expect(table.isfrozen(alice)).toBe(true)
		expect(toHex(alice.publicKey)).toBe(
			"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
		)
		expect(toHex(bob.publicKey)).toBe(
			"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
		)
		expect(toHex(alice.secretKey)).toBe(toHex(aliceSeed))
		expect(toHex(bob.secretKey)).toBe(toHex(bobSeed))
		-- Mutating the caller's seed does not change the stored secret key.
		buffer.writeu8(aliceSeed, 0, 0x00)
		expect(toHex(alice.secretKey)).toBe(
			"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
		)
		local shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
		expect(toHex(X25519.sharedSecret(alice.secretKey, bob.publicKey))).toBe(shared)
		expect(toHex(X25519.sharedSecret(bob.secretKey, alice.publicKey))).toBe(shared)
	end)

	it("matches the RFC 7748 §5.2 iterated test vector after one iteration", function()
		local k = fromHex("09" .. string.rep("00", 31))
		local u = fromHex("09" .. string.rep("00", 31))
		expect(toHex(X25519.scalarMult(k, u))).toBe(
			"422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
		)
	end)

	it("masks the top bit of u and reduces non-canonical u modulo p", function()
		local scalar = fromHex(X25519_VECTORS[1].scalar)
		local u = fromHex(X25519_VECTORS[1].u)
		local withTopBit = flipByte(u, 31, 0x80)
		expect(X25519.scalarMult(scalar, withTopBit)).toEqual(X25519.scalarMult(scalar, u))
		-- u = p + 9 = 2^255 - 10 is non-canonical and congruent to the base point 9.
		local pPlusNine = fromHex("f6" .. string.rep("ff", 30) .. "7f")
		expect(X25519.scalarMult(scalar, pPlusNine)).toEqual(
			X25519.scalarMult(scalar, X25519.basePoint())
		)
	end)

	it("returns zero for low-order u and sharedSecret rejects it", function()
		local scalar = fromHex(X25519_VECTORS[1].scalar)
		local zeroOutput = zeroBytes(32)
		expect(X25519.scalarMult(scalar, zeroBytes(32))).toEqual(zeroOutput)
		expect(X25519.scalarMult(scalar, fromHex("01" .. string.rep("00", 31)))).toEqual(zeroOutput)
		expect(X25519.scalarMult(scalar, fromHex("ec" .. string.rep("ff", 30) .. "7f"))).toEqual(
			zeroOutput
		)
		expect(function()
			X25519.sharedSecret(scalar, zeroBytes(32))
		end).toThrow("all-zero shared secret")
		expect(function()
			X25519.sharedSecret(scalar, fromHex("01" .. string.rep("00", 31)))
		end).toThrow("all-zero shared secret")
	end)

	it("validates scalar, coordinate, seed, and key lengths", function()
		local scalar = fromHex(X25519_VECTORS[1].scalar)
		expect(function()
			X25519.scalarMult(zeroBytes(31), X25519.basePoint())
		end).toThrow("X25519 scalar must be exactly 32 bytes")
		expect(function()
			X25519.scalarMult(scalar, zeroBytes(33))
		end).toThrow("X25519 u-coordinate must be exactly 32 bytes")
		expect(function()
			X25519.keyPairFromSeed(zeroBytes(31))
		end).toThrow("X25519 seed must be exactly 32 bytes")
		expect(function()
			X25519.sharedSecret(zeroBytes(31), X25519.basePoint())
		end).toThrow("X25519 scalar must be exactly 32 bytes")
		expect(function()
			X25519.sharedSecret(scalar, zeroBytes(31))
		end).toThrow("X25519 u-coordinate must be exactly 32 bytes")
		expect(function()
			X25519.scalarMult(5 :: any, X25519.basePoint())
		end).toThrow("X25519 scalar")
		expect(function()
			X25519.keyPairFromSeed("seed" :: any)
		end).toThrow("X25519 seed")
	end)
end)
