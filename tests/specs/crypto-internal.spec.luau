--!strict
-- Lune-only tests for internal crypto primitives. Official vectors are copied
-- from RFC 8439, FIPS 197, and the NIST CAVP test suites.

local Harness = require("../harness")
local Bytes = require("../../src/crypto/Bytes")
local ChaCha20 = require("../../src/crypto/ChaCha20")
local Poly1305 = require("../../src/crypto/Poly1305")
local Aes256 = require("../../src/crypto/Aes256")
local NonceSequence = require("../../src/crypto/NonceSequence")

local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function fromHex(hex: string): buffer
	return Bytes.fromHex(hex)
end

local function toHex(bytes: buffer): string
	return Bytes.hex(bytes)
end

local function zeroBytes(count: number): buffer
	return buffer.create(count)
end

describe("ChaCha20 (RFC 8439 test vectors)", function()
	it("matches the §2.3.2 block function vector", function()
		local key = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
		local nonce = fromHex("000000090000004a00000000")
		local block = ChaCha20.block(key, nonce, 1)
		expect(toHex(block)).toBe(
			"10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
				.. "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
		)
	end)

	it("matches the §2.4.2 encryption vector", function()
		local key = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
		local nonce = fromHex("000000000000004a00000000")
		local plaintext =
			"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
		local ciphertext = ChaCha20.xor(key, nonce, 1, buffer.fromstring(plaintext))
		expect(toHex(ciphertext)).toBe(
			"6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
				.. "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
				.. "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
				.. "5af90bbf74a35be6b40b8eedf2785e42874d"
		)
		expect(ChaCha20.xor(key, nonce, 1, ciphertext)).toEqual(buffer.fromstring(plaintext))
	end)

	it("validates key, nonce, and counter", function()
		local key = zeroBytes(32)
		local nonce = zeroBytes(12)
		expect(function()
			ChaCha20.block(zeroBytes(31), nonce, 0)
		end).toThrow("32 bytes")
		expect(function()
			ChaCha20.block(key, zeroBytes(11), 0)
		end).toThrow("12 bytes")
		expect(function()
			ChaCha20.block(key, nonce, -1)
		end).toThrow("counter")
		expect(function()
			ChaCha20.block(key, nonce, 0x100000000)
		end).toThrow("counter")
		expect(function()
			ChaCha20.block(key, nonce, 0.5)
		end).toThrow("counter")
	end)
end)

describe("Poly1305 (RFC 8439 §2.5.2 test vector)", function()
	it("authenticates the RFC 8439 message", function()
		local key = fromHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
		local message = "Cryptographic Forum Research Group"
		expect(toHex(Poly1305.compute(key, buffer.fromstring(message)))).toBe(
			"a8061dc1305136c6c22b8baf0c0127a9"
		)
		-- The same message with a changed byte or key must not authenticate to the
		-- same tag.
		local changedMessage = buffer.fromstring(message)
		buffer.writeu8(changedMessage, 0, 0x44)
		expect(toHex(Poly1305.compute(key, changedMessage))).notToBe(
			"a8061dc1305136c6c22b8baf0c0127a9"
		)
		local changedKey =
			fromHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51c")
		expect(toHex(Poly1305.compute(changedKey, buffer.fromstring(message)))).notToBe(
			"a8061dc1305136c6c22b8baf0c0127a9"
		)
	end)

	it("handles empty messages and validates its key", function()
		-- RFC 8439 allows empty messages; an all-zero key makes the tag zero
		-- because r = 0 and s = 0. This is a self-consistency check, not an
		-- official vector.
		expect(toHex(Poly1305.compute(zeroBytes(32), zeroBytes(0)))).toBe(string.rep("00", 16))
		expect(function()
			Poly1305.compute(zeroBytes(31), zeroBytes(0))
		end).toThrow("32 bytes")
	end)
end)

describe("AES-256 block cipher (FIPS 197 Appendix C.3)", function()
	it("matches the AES-256 block vector", function()
		local key = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
		local plaintext = fromHex("00112233445566778899aabbccddeeff")
		local roundKeys = Aes256.expandKey(key)
		expect(toHex(Aes256.encryptBlock(roundKeys, plaintext))).toBe(
			"8ea2b7ca516745bfeafc49904b496089"
		)
	end)

	it("rejects keys that are not 32 bytes", function()
		expect(function()
			Aes256.expandKey(zeroBytes(16))
		end).toThrow("32-byte key")
		expect(function()
			Aes256.expandKey(zeroBytes(33))
		end).toThrow("32-byte key")
	end)
end)

describe("NonceSequence", function()
	it("builds prefix + big-endian counter nonces and copies the prefix", function()
		local prefix = fromHex("0102030405060708")
		local nextNonce = NonceSequence.new(prefix)
		buffer.copy(prefix, 0, zeroBytes(8), 0, 8)
		expect(toHex(nextNonce())).toBe("010203040506070800000000")
		expect(toHex(nextNonce())).toBe("010203040506070800000001")
		expect(toHex(nextNonce())).toBe("010203040506070800000002")
	end)

	it("rejects prefixes that are not 8 bytes", function()
		expect(function()
			NonceSequence.new(zeroBytes(7))
		end).toThrow("8 bytes")
		expect(function()
			NonceSequence.new(zeroBytes(9))
		end).toThrow("8 bytes")
	end)
end)
