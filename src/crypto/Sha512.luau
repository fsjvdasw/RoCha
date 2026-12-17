--!strict
-- Internal SHA-512 (FIPS 180-4), used by Ed25519. 64-bit words are represented
-- as (hi, lo) pairs of unsigned 32-bit numbers in Luau doubles.

local Sha512 = {}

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

local bit32 = bit32
local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local rshift = bit32.rshift
local lshift = bit32.lshift
local MOD = 4294967296

local K_HEX = {
	"428a2f98d728ae22",
	"7137449123ef65cd",
	"b5c0fbcfec4d3b2f",
	"e9b5dba58189dbbc",
	"3956c25bf348b538",
	"59f111f1b605d019",
	"923f82a4af194f9b",
	"ab1c5ed5da6d8118",
	"d807aa98a3030242",
	"12835b0145706fbe",
	"243185be4ee4b28c",
	"550c7dc3d5ffb4e2",
	"72be5d74f27b896f",
	"80deb1fe3b1696b1",
	"9bdc06a725c71235",
	"c19bf174cf692694",
	"e49b69c19ef14ad2",
	"efbe4786384f25e3",
	"0fc19dc68b8cd5b5",
	"240ca1cc77ac9c65",
	"2de92c6f592b0275",
	"4a7484aa6ea6e483",
	"5cb0a9dcbd41fbd4",
	"76f988da831153b5",
	"983e5152ee66dfab",
	"a831c66d2db43210",
	"b00327c898fb213f",
	"bf597fc7beef0ee4",
	"c6e00bf33da88fc2",
	"d5a79147930aa725",
	"06ca6351e003826f",
	"142929670a0e6e70",
	"27b70a8546d22ffc",
	"2e1b21385c26c926",
	"4d2c6dfc5ac42aed",
	"53380d139d95b3df",
	"650a73548baf63de",
	"766a0abb3c77b2a8",
	"81c2c92e47edaee6",
	"92722c851482353b",
	"a2bfe8a14cf10364",
	"a81a664bbc423001",
	"c24b8b70d0f89791",
	"c76c51a30654be30",
	"d192e819d6ef5218",
	"d69906245565a910",
	"f40e35855771202a",
	"106aa07032bbd1b8",
	"19a4c116b8d2d0c8",
	"1e376c085141ab53",
	"2748774cdf8eeb99",
	"34b0bcb5e19b48a8",
	"391c0cb3c5c95a63",
	"4ed8aa4ae3418acb",
	"5b9cca4f7763e373",
	"682e6ff3d6b2b8a3",
	"748f82ee5defb2fc",
	"78a5636f43172f60",
	"84c87814a1f0ab72",
	"8cc702081a6439ec",
	"90befffa23631e28",
	"a4506cebde82bde9",
	"bef9a3f7b2c67915",
	"c67178f2e372532b",
	"ca273eceea26619c",
	"d186b8c721c0c207",
	"eada7dd6cde0eb1e",
	"f57d4f7fee6ed178",
	"06f067aa72176fba",
	"0a637dc5a2c898a6",
	"113f9804bef90dae",
	"1b710b35131c471b",
	"28db77f523047d84",
	"32caab7b40c72493",
	"3c9ebe0a15c9bebc",
	"431d67c49c100d4c",
	"4cc5d4becb3e42b6",
	"597f299cfc657e2a",
	"5fcb6fab3ad6faec",
	"6c44198c4a475817",
}

local INITIAL_HEX = {
	"6a09e667f3bcc908",
	"bb67ae8584caa73b",
	"3c6ef372fe94f82b",
	"a54ff53a5f1d36f1",
	"510e527fade682d1",
	"9b05688c2b3e6c1f",
	"1f83d9abfb41bd6b",
	"5be0cd19137e2179",
}

local K_H: { number } = table.create(80)
local K_L: { number } = table.create(80)
for index, hex in K_HEX do
	K_H[index] = tonumber(string.sub(hex, 1, 8), 16) :: number
	K_L[index] = tonumber(string.sub(hex, 9, 16), 16) :: number
end
local INITIAL_H: { number } = table.create(8)
local INITIAL_L: { number } = table.create(8)
for index, hex in INITIAL_HEX do
	INITIAL_H[index] = tonumber(string.sub(hex, 1, 8), 16) :: number
	INITIAL_L[index] = tonumber(string.sub(hex, 9, 16), 16) :: number
end

local function add64(ah: number, al: number, bh: number, bl: number): (number, number)
	local lo = al + bl
	local carry = 0
	if lo >= MOD then
		lo -= MOD
		carry = 1
	end
	return (ah + bh + carry) % MOD, lo
end

local function rotr64(hi: number, lo: number, n: number): (number, number)
	if n == 0 then
		return hi, lo
	elseif n == 32 then
		return lo, hi
	elseif n < 32 then
		return bor(rshift(hi, n), lshift(lo, 32 - n)), bor(rshift(lo, n), lshift(hi, 32 - n))
	end
	local m = n - 32
	return bor(rshift(lo, m), lshift(hi, 32 - m)), bor(rshift(hi, m), lshift(lo, 32 - m))
end

local function shr64(hi: number, lo: number, n: number): (number, number)
	if n == 0 then
		return hi, lo
	elseif n == 32 then
		return 0, hi
	elseif n < 32 then
		return rshift(hi, n), bor(rshift(lo, n), lshift(hi, 32 - n))
	end
	return 0, rshift(hi, n - 32)
end

local function compress(hashH: { number }, hashL: { number }, block: buffer, blockOffset: number)
	local wH: { number } = table.create(80)
	local wL: { number } = table.create(80)
	for index = 1, 16 do
		local offset = blockOffset + (index - 1) * 8
		wH[index] = Bytes.readU32BE(block, offset)
		wL[index] = Bytes.readU32BE(block, offset + 4)
	end
	for index = 17, 80 do
		-- sigma0(W[t-15]) = ROTR^1 xor ROTR^8 xor SHR^7
		local xH, xL = wH[index - 15], wL[index - 15]
		local r1H, r1L = rotr64(xH, xL, 1)
		local r8H, r8L = rotr64(xH, xL, 8)
		local s7H, s7L = shr64(xH, xL, 7)
		local sigma0H = bxor(bxor(r1H, r8H), s7H)
		local sigma0L = bxor(bxor(r1L, r8L), s7L)

		-- sigma1(W[t-2]) = ROTR^19 xor ROTR^61 xor SHR^6
		local yH, yL = wH[index - 2], wL[index - 2]
		local y19H, y19L = rotr64(yH, yL, 19)
		local y61H, y61L = rotr64(yH, yL, 61)
		local y6H, y6L = shr64(yH, yL, 6)
		local sigma1H = bxor(bxor(y19H, y61H), y6H)
		local sigma1L = bxor(bxor(y19L, y61L), y6L)

		local sumH, sumL = add64(wH[index - 16], wL[index - 16], sigma0H, sigma0L)
		sumH, sumL = add64(sumH, sumL, wH[index - 7], wL[index - 7])
		sumH, sumL = add64(sumH, sumL, sigma1H, sigma1L)
		wH[index] = sumH
		wL[index] = sumL
	end

	local aH, aL = hashH[1], hashL[1]
	local bH, bL = hashH[2], hashL[2]
	local cH, cL = hashH[3], hashL[3]
	local dH, dL = hashH[4], hashL[4]
	local eH, eL = hashH[5], hashL[5]
	local fH, fL = hashH[6], hashL[6]
	local gH, gL = hashH[7], hashL[7]
	local hH, hL = hashH[8], hashL[8]

	for index = 1, 80 do
		-- Sigma1(e) = ROTR^14 xor ROTR^18 xor ROTR^41
		local e14H, e14L = rotr64(eH, eL, 14)
		local e18H, e18L = rotr64(eH, eL, 18)
		local e41H, e41L = rotr64(eH, eL, 41)
		local sigma1H = bxor(bxor(e14H, e18H), e41H)
		local sigma1L = bxor(bxor(e14L, e18L), e41L)

		-- Ch(e, f, g) = g xor (e & (f xor g))
		local chH = bxor(gH, band(eH, bxor(fH, gH)))
		local chL = bxor(gL, band(eL, bxor(fL, gL)))

		local t1H, t1L = add64(hH, hL, sigma1H, sigma1L)
		t1H, t1L = add64(t1H, t1L, chH, chL)
		t1H, t1L = add64(t1H, t1L, K_H[index], K_L[index])
		t1H, t1L = add64(t1H, t1L, wH[index], wL[index])

		-- Sigma0(a) = ROTR^28 xor ROTR^34 xor ROTR^39
		local a28H, a28L = rotr64(aH, aL, 28)
		local a34H, a34L = rotr64(aH, aL, 34)
		local a39H, a39L = rotr64(aH, aL, 39)
		local sigma0H = bxor(bxor(a28H, a34H), a39H)
		local sigma0L = bxor(bxor(a28L, a34L), a39L)

		-- Maj(a, b, c) = (a & b) xor (a & c) xor (b & c)
		local majH = bxor(bxor(band(aH, bH), band(aH, cH)), band(bH, cH))
		local majL = bxor(bxor(band(aL, bL), band(aL, cL)), band(bL, cL))

		local t2H, t2L = add64(sigma0H, sigma0L, majH, majL)

		hH, hL = gH, gL
		gH, gL = fH, fL
		fH, fL = eH, eL
		eH, eL = add64(dH, dL, t1H, t1L)
		dH, dL = cH, cL
		cH, cL = bH, bL
		bH, bL = aH, aL
		aH, aL = add64(t1H, t1L, t2H, t2L)
	end

	hashH[1], hashL[1] = add64(hashH[1], hashL[1], aH, aL)
	hashH[2], hashL[2] = add64(hashH[2], hashL[2], bH, bL)
	hashH[3], hashL[3] = add64(hashH[3], hashL[3], cH, cL)
	hashH[4], hashL[4] = add64(hashH[4], hashL[4], dH, dL)
	hashH[5], hashL[5] = add64(hashH[5], hashL[5], eH, eL)
	hashH[6], hashL[6] = add64(hashH[6], hashL[6], fH, fL)
	hashH[7], hashL[7] = add64(hashH[7], hashL[7], gH, gL)
	hashH[8], hashL[8] = add64(hashH[8], hashL[8], hH, hL)
end

function Sha512.hash(message: Bytes): buffer
	local data = Bytes.toBuffer(message, "Sha512 message")
	local length = buffer.len(data)
	local paddedLength = ((length + 17 + 127) // 128) * 128
	local padded = buffer.create(paddedLength)
	buffer.copy(padded, 0, data, 0, length)
	buffer.writeu8(padded, length, 0x80)
	local bitLengthLow = (length * 8) % MOD
	local bitLengthHigh = length // 536870912
	Bytes.writeU32BE(padded, paddedLength - 8, bitLengthHigh)
	Bytes.writeU32BE(padded, paddedLength - 4, bitLengthLow)

	local hashH = table.clone(INITIAL_H)
	local hashL = table.clone(INITIAL_L)
	for offset = 0, paddedLength - 1, 128 do
		compress(hashH, hashL, padded, offset)
	end

	local digest = buffer.create(64)
	for index = 1, 8 do
		Bytes.writeU32BE(digest, (index - 1) * 8, hashH[index])
		Bytes.writeU32BE(digest, (index - 1) * 8 + 4, hashL[index])
	end
	return digest
end

return Sha512
