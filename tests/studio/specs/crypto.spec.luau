--!strict
-- Public Crypto API smoke vectors that run inside Roblox Studio. These use
-- the same official RFC/NIST vectors as tests/specs/crypto.spec.luau but stay
-- compact so the Studio run is quick.

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local testsFolder = ReplicatedStorage:WaitForChild("RoChaTests")
local harnessInstance = testsFolder:WaitForChild("Harness") :: ModuleScript
local Harness = require(harnessInstance)

local rochaInstance = ReplicatedStorage:WaitForChild("RoCha") :: ModuleScript
local RoCha = require(rochaInstance)
local Crypto = RoCha.Crypto

local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function fromHex(hex: string): buffer
	local out = buffer.create(#hex // 2)
	for index = 0, #hex // 2 - 1 do
		buffer.writeu8(
			out,
			index,
			tonumber(string.sub(hex, index * 2 + 1, index * 2 + 2), 16) :: number
		)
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

local function flipByte(data: buffer, index: number): buffer
	local out = buffer.create(buffer.len(data))
	buffer.copy(out, 0, data, 0, buffer.len(data))
	buffer.writeu8(out, index, bit32.bxor(buffer.readu8(out, index), 1))
	return out
end

describe("Crypto in Roblox Studio", function()
	it("loads every crypto namespace through Instance requires", function()
		expect(table.isfrozen(Crypto)).toBe(true)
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
		end
	end)

	it("matches RFC 4648 Base64 vectors", function()
		expect(Crypto.Base64.encode("f")).toBe("Zg==")
		expect(Crypto.Base64.encode("foobar")).toBe("Zm9vYmFy")
		expect(Crypto.Base64.decode("Zm9vYmE=")).toEqual(buffer.fromstring("fooba"))
		expect(function()
			Crypto.Base64.decode("Zh==")
		end).toThrow("non-canonical")
	end)

	it("matches SHA-256 and HKDF-SHA256 vectors", function()
		expect(Crypto.Sha256.hex("abc")).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		)
		expect(Crypto.Sha256.hex("")).toBe(
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		)
		-- RFC 5869 A.1.
		local ikm = fromHex(string.rep("0b", 22))
		local salt = fromHex("000102030405060708090a0b0c")
		local info = fromHex("f0f1f2f3f4f5f6f7f8f9")
		expect(toHex(Crypto.Hkdf.extract(salt, ikm))).toBe(
			"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
		)
		expect(toHex(Crypto.Hkdf.derive(ikm, salt, info, 42))).toBe(
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
		)
	end)

	it("matches RFC 8439 ChaCha20-Poly1305 and rejects tampering", function()
		-- RFC 8439 §2.8.2.
		local key = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
		local nonce = fromHex("070000004041424344454647")
		local aad = fromHex("50515253c0c1c2c3c4c5c6c7")
		local plaintext =
			"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
		local encrypted = Crypto.ChaCha20Poly1305.encrypt(key, nonce, plaintext, aad)
		expect(toHex(encrypted.ciphertext)).toBe(
			"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
				.. "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
				.. "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
				.. "3ff4def08e4b7a9de576d26586cec64b6116"
		)
		expect(toHex(encrypted.tag)).toBe("1ae10b594f09e26a7e902ecbd0600691")
		expect(
			buffer.tostring(
				Crypto.ChaCha20Poly1305.decrypt(
					key,
					nonce,
					encrypted.ciphertext,
					encrypted.tag,
					aad
				)
			)
		).toBe(plaintext)
		expect(function()
			Crypto.ChaCha20Poly1305.decrypt(
				key,
				nonce,
				flipByte(encrypted.ciphertext, 0),
				encrypted.tag,
				aad
			)
		end).toThrow("authentication failed")
		local sealer = Crypto.ChaCha20Poly1305.sealer(key, fromHex("0102030405060708"))
		local sealed = sealer:seal("hello", "aad")
		expect(toHex(sealed.nonce)).toBe("010203040506070800000000")
		expect(
			buffer.tostring(
				Crypto.ChaCha20Poly1305.decrypt(
					key,
					sealed.nonce,
					sealed.ciphertext,
					sealed.tag,
					"aad"
				)
			)
		).toBe("hello")
	end)

	it("matches NIST AES-256-GCM vectors and rejects tampering", function()
		-- All-zero key/nonce/plaintext test case.
		local zeroKey = buffer.create(32)
		local zeroNonce = buffer.create(12)
		local zero = Crypto.Aes256Gcm.encrypt(zeroKey, zeroNonce, buffer.create(16))
		expect(toHex(zero.ciphertext)).toBe("cea7403d4d606b6e074ec5d3baf39d18")
		expect(toHex(zero.tag)).toBe("d0d1c8a799996bf0265b98b5d48ab919")
		expect(Crypto.Aes256Gcm.decrypt(zeroKey, zeroNonce, zero.ciphertext, zero.tag)).toEqual(
			buffer.create(16)
		)
		-- NIST CAVP gcmEncryptExtIV256.rsp, Count 0 (PTlen=128, AADlen=128).
		local key = fromHex("92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b")
		local nonce = fromHex("ac93a1a6145299bde902f21a")
		local plaintext = fromHex("2d71bcfa914e4ac045b2aa60955fad24")
		local aad = fromHex("1e0889016f67601c8ebea4943bc23ad6")
		local encrypted = Crypto.Aes256Gcm.encrypt(key, nonce, plaintext, aad)
		expect(toHex(encrypted.ciphertext)).toBe("8995ae2e6df3dbf96fac7b7137bae67f")
		expect(toHex(encrypted.tag)).toBe("eca5aa77d51d4a0a14d9c51e1da474ab")
		expect(Crypto.Aes256Gcm.decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad)).toEqual(
			plaintext
		)
		expect(function()
			Crypto.Aes256Gcm.decrypt(
				key,
				nonce,
				encrypted.ciphertext,
				flipByte(encrypted.tag, 0),
				aad
			)
		end).toThrow("authentication failed")
	end)

	it("requires caller entropy for Random and produces deterministic bytes", function()
		expect(function()
			Crypto.Random.create(nil :: any)
		end).toThrow("entropyProvider")
		local function createGenerator(seedHex: string)
			return Crypto.Random.create(function(byteLength: number): buffer
				expect(byteLength).toBe(32)
				return fromHex(seedHex)
			end)
		end
		local first = createGenerator(string.rep("11", 32))
		local second = createGenerator(string.rep("11", 32))
		local third = createGenerator(string.rep("22", 32))
		expect(first:bytes(32)).toEqual(second:bytes(32))
		expect(first:bytes(32)).notToEqual(third:bytes(32))
	end)

	it("matches RFC 8032 Ed25519 TEST 1 and TEST 2 vectors", function()
		local vectors = {
			{
				seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
				publicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
				message = "",
				signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
			},
			{
				seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
				publicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
				message = "72",
				signature = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
			},
		}
		for _, vector in vectors do
			local keyPair = Crypto.Ed25519.keyPairFromSeed(fromHex(vector.seed))
			expect(toHex(keyPair.publicKey)).toBe(vector.publicKey)
			local message = fromHex(vector.message)
			local signature = Crypto.Ed25519.sign(message, keyPair.secretKey)
			expect(toHex(signature)).toBe(vector.signature)
			expect(Crypto.Ed25519.verify(signature, message, keyPair.publicKey)).toBe(true)
			expect(Crypto.Ed25519.verify(signature, "tampered", keyPair.publicKey)).toBe(false)
			expect(Crypto.Ed25519.verify(flipByte(signature, 0), message, keyPair.publicKey)).toBe(
				false
			)
		end
	end)

	it("matches RFC 7748 X25519 vectors and rejects low-order shared secrets", function()
		local scalar = fromHex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
		local u = fromHex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
		expect(toHex(Crypto.X25519.scalarMult(scalar, u))).toBe(
			"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
		)
		local alice = Crypto.X25519.keyPairFromSeed(
			fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
		)
		local bob = Crypto.X25519.keyPairFromSeed(
			fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
		)
		local expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
		expect(toHex(Crypto.X25519.sharedSecret(alice.secretKey, bob.publicKey))).toBe(expected)
		expect(toHex(Crypto.X25519.sharedSecret(bob.secretKey, alice.publicKey))).toBe(expected)
		expect(function()
			Crypto.X25519.sharedSecret(alice.secretKey, buffer.create(32))
		end).toThrow("all-zero shared secret")
	end)
end)
