--!strict
local Harness = require("../harness")
local Schema = require("../../src/Schema")

local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function failure(result: any): Schema.ValidationError
	if result.success then
		error("Expected failure, but parsing succeeded", 0)
	end
	return result.error
end

describe("Schema.string", function()
	it("accepts strings within bounds", function()
		local schema: Schema.Schema<string> = Schema.string({ min = 2, max = 4 })
		expect(schema.parse("abc")).toBe("abc")
		expect(schema.parse("ab")).toBe("ab")
		expect(schema.parse("abcd")).toBe("abcd")
	end)

	it("rejects wrong types and length violations with clear codes", function()
		local schema = Schema.string({ min = 2, max = 4, length = nil })
		local err = failure(schema.safeParse(123))
		expect(err.issues[1].code).toBe("invalid_type")
		expect(err.issues[1].message).toContain("Expected string, received number")

		local short = failure(schema.safeParse("a"))
		expect(short.issues[1].code).toBe("too_small")

		local long = failure(schema.safeParse("abcde"))
		expect(long.issues[1].code).toBe("too_big")

		local exact = Schema.string({ length = 3 })
		expect(exact.parse("abc")).toBe("abc")
		expect(failure(exact.safeParse("ab")).issues[1].code).toBe("invalid_length")
	end)

	it("rejects oversized strings by default and respects per-call options", function()
		local huge = string.rep("a", Schema.limits.maxStringLength + 1)
		local err = failure(Schema.string().safeParse(huge))
		expect(err.issues[1].code).toBe("too_big")
		expect(err.issues[1].message).toContain("exceeds maximum")

		local custom = failure(Schema.string().safeParse("abcdef", { maxStringLength = 3 }))
		expect(custom.issues[1].code).toBe("too_big")
	end)

	it("validates constructor options", function()
		expect(function()
			Schema.string({ min = 5, max = 2 })
		end).toThrow("min cannot be greater")
		expect(function()
			Schema.string({ min = -1 })
		end).toThrow("non-negative integer")
	end)
end)

describe("Schema.number", function()
	it("accepts finite numbers and enforces bounds and integers", function()
		local schema = Schema.number({ min = 0, max = 10, integer = true })
		expect(schema.parse(0)).toBe(0)
		expect(schema.parse(10)).toBe(10)
		expect(failure(schema.safeParse(-1)).issues[1].code).toBe("too_small")
		expect(failure(schema.safeParse(11)).issues[1].code).toBe("too_big")
		expect(failure(schema.safeParse(2.5)).issues[1].code).toBe("invalid_type")
		expect(failure(schema.safeParse("2")).issues[1].code).toBe("invalid_type")
	end)

	it("always rejects NaN and infinities", function()
		local nan = 0 / 0
		local schema = Schema.number()
		local nanErr = failure(schema.safeParse(nan))
		expect(nanErr.issues[1].code).toBe("not_finite")
		expect(nanErr.issues[1].message).toContain("NaN")
		expect(failure(schema.safeParse(math.huge)).issues[1].message).toContain("infinity")
		expect(failure(schema.safeParse(-math.huge)).issues[1].code).toBe("not_finite")
	end)

	it("validates constructor options", function()
		expect(function()
			Schema.number({ min = 0 / 0 })
		end).toThrow("finite")
	end)
end)

describe("Schema.boolean, literal, and enum", function()
	it("validates booleans strictly", function()
		local schema = Schema.boolean()
		expect(schema.parse(true)).toBe(true)
		expect(schema.parse(false)).toBe(false)
		expect(failure(schema.safeParse("true")).issues[1].code).toBe("invalid_type")
	end)

	it("matches exact literal values", function()
		local admin = Schema.literal("admin")
		expect(admin.parse("admin")).toBe("admin")
		expect(failure(admin.safeParse("user")).issues[1].code).toBe("invalid_literal")
		expect(Schema.literal(42).parse(42)).toBe(42)
		expect(Schema.literal(true).parse(true)).toBe(true)
		expect(function()
			Schema.literal(0 / 0)
		end).toThrow("Invalid literal")
	end)

	it("matches allowed enum values", function()
		local schema = Schema.enum({ "red", "green", "blue" })
		expect(schema.parse("green")).toBe("green")
		local err = failure(schema.safeParse("yellow"))
		expect(err.issues[1].code).toBe("invalid_enum_value")
		expect(err.issues[1].message).toContain('"red"')
		expect(failure(schema.safeParse(0 / 0)).issues[1].code).toBe("invalid_enum_value")
		expect(failure(schema.safeParse({})).issues[1].code).toBe("invalid_enum_value")
		expect(function()
			Schema.enum({})
		end).toThrow("non-empty")
	end)
end)

describe("Schema.array", function()
	it("parses dense arrays and reports element paths", function()
		local schema = Schema.array(Schema.number({ min = 0 }))
		expect(schema.parse({ 1, 2, 3 })).toEqual({ 1, 2, 3 })
		local err = failure(schema.safeParse({ 1, -2, 3, -4 }))
		expect(#err.issues).toBe(2)
		expect(err.issues[1].path).toEqual({ 2 })
		expect(err.issues[2].path).toEqual({ 4 })
	end)

	it("rejects holes, mixed keys, non-arrays, and size violations", function()
		local schema = Schema.array(Schema.string())
		expect(failure(schema.safeParse({ [1] = "a", [3] = "c" })).issues[1].message).toContain(
			"dense array"
		)
		local mixed: any = { "a" }
		mixed.extra = "b"
		expect(failure(schema.safeParse(mixed)).issues[1].message).toContain("integer keys")
		expect(failure(schema.safeParse("nope")).issues[1].code).toBe("invalid_type")

		local bounded = Schema.array(Schema.number(), { min = 1, max = 2 })
		expect(failure(bounded.safeParse({})).issues[1].code).toBe("too_small")
		expect(failure(bounded.safeParse({ 1, 2, 3 })).issues[1].code).toBe("too_big")
		local customLimit =
			failure(Schema.array(Schema.number()).safeParse({ 1, 2, 3 }, { maxTableEntries = 2 }))
		expect(customLimit.issues[1].code).toBe("too_big")
	end)

	it("rejects oversized tables by default", function()
		local values = table.create(Schema.limits.maxTableEntries + 1, 1)
		local err = failure(Schema.array(Schema.number()).safeParse(values))
		expect(err.issues[1].code).toBe("too_big")
	end)
end)

describe("Schema.object", function()
	local User = Schema.object({
		name = Schema.string({ min = 1 }),
		age = Schema.number({ integer = true, min = 0 }),
		nickname = Schema.optional(Schema.string()),
	})

	it("parses valid objects and optional keys", function()
		expect(User.parse({ name = "Ada", age = 36 })).toEqual({ name = "Ada", age = 36 })
		local withNick = User.parse({ name = "Ada", age = 36, nickname = "A" })
		expect(withNick.nickname).toBe("A")
	end)

	it("rejects unknown keys by default and supports strip mode", function()
		local err = failure(User.safeParse({ name = "Ada", age = 36, admin = true }))
		expect(err.issues[1].code).toBe("unrecognized_key")
		expect(err.issues[1].path).toEqual({ "admin" })

		local strip = Schema.object({ a = Schema.number() }, { unknownKeys = "strip" })
		local input = { a = 1, b = 2 }
		local output = strip.parse(input)
		expect(output).toEqual({ a = 1 })
		expect((input :: any).b).toBe(2)
	end)

	it("reports nested paths and required fields", function()
		local Profile = Schema.object({ user = User })
		local err = failure(Profile.safeParse({ user = { name = "", age = 1.5 } }))
		expect(#err.issues).toBe(2)
		expect(err.issues[1].path).toEqual({ "user", "name" })
		expect(err.issues[1].code).toBe("too_small")
		expect(err.issues[2].path).toEqual({ "user", "age" })

		local missing = failure(User.safeParse({ name = "Ada" }))
		expect(missing.issues[1].path).toEqual({ "age" })
		expect(missing.issues[1].message).toContain("received nil")
	end)

	it("rejects non-string keys and oversized objects", function()
		expect(failure(Schema.object({}).safeParse({ [1] = "x" })).issues[1].message).toContain(
			"string keys"
		)
		local many: { [string]: number } = {}
		for i = 1, Schema.limits.maxTableEntries + 1 do
			many[`key{i}`] = i
		end
		local err = failure(Schema.object({}).safeParse(many))
		expect(err.issues[1].code).toBe("too_big")
		local limited =
			failure(Schema.object({}).safeParse({ a = 1, b = 2, c = 3 }, { maxTableEntries = 2 }))
		expect(limited.issues[1].code).toBe("too_big")
	end)

	it("validates shape definitions", function()
		expect(function()
			Schema.object({ bad = "not a schema" :: any })
		end).toThrow("not a RoCha Schema")
		expect(function()
			Schema.object({}, { unknownKeys = "passthrough" :: any })
		end).toThrow("unknownKeys")
	end)
end)

describe("Schema.map", function()
	it("validates keys and values with paths", function()
		local schema = Schema.map(Schema.string({ min = 1 }), Schema.number(), { min = 1, max = 2 })
		expect(schema.parse({ a = 1, b = 2 })).toEqual({ a = 1, b = 2 })

		local badValue = failure(schema.safeParse({ a = "no" }))
		expect(badValue.issues[1].code).toBe("invalid_type")
		expect(badValue.issues[1].path).toEqual({ "a" })

		local badKey = failure(schema.safeParse({ [""] = 1 }))
		expect(badKey.issues[1].code).toBe("too_small")
		expect(badKey.issues[1].message).toContain("Invalid map key")

		local empty = failure(schema.safeParse({}))
		expect(empty.issues[1].code).toBe("too_small")
		local tooMany = failure(schema.safeParse({ a = 1, b = 2, c = 3 }))
		expect(tooMany.issues[1].code).toBe("too_big")

		local numeric = Schema.map(Schema.number(), Schema.boolean())
		expect(numeric.parse({ [1] = true })).toEqual({ [1] = true })
		local badNumeric = failure(numeric.safeParse({ [1] = "yes" }))
		expect(badNumeric.issues[1].path).toEqual({ 1 })
	end)
end)

describe("Schema.union and optional", function()
	it("returns the first matching branch", function()
		local schema = Schema.union({ Schema.string(), Schema.number(), Schema.boolean() })
		expect(schema.parse("x")).toBe("x")
		expect(schema.parse(2)).toBe(2)
		expect(schema.parse(false)).toBe(false)
	end)

	it("reports union failures with nested branch errors", function()
		local schema = Schema.union({ Schema.string(), Schema.number() })
		local err = failure(schema.safeParse(true))
		expect(err.issues[1].code).toBe("invalid_union")
		expect(#err.issues[1].unionErrors).toBe(2)
		expect(err.issues[1].unionErrors[1][1].message).toContain("Expected string")
		expect(function()
			Schema.union({})
		end).toThrow("non-empty")
	end)

	it("handles optional values and method syntax", function()
		local opt = Schema.string().optional()
		expect(opt.parse(nil)).toBe(nil)
		expect(opt.parse("ok")).toBe("ok")
		expect(failure(opt.safeParse(5)).issues[1].code).toBe("invalid_type")
		local standalone = Schema.optional(Schema.number())
		expect(standalone.parse(nil)).toBe(nil)
		expect(function()
			Schema.optional("nope" :: any)
		end).toThrow("RoCha Schema")
	end)
end)

describe("Schema limits and errors", function()
	it("throws a structured ValidationError from parse", function()
		local profile = Schema.object({ user = Schema.object({ name = Schema.string() }) })
		local ok, err = pcall(function()
			profile.parse({ user = { name = 5 } })
		end)
		expect(ok).toBe(false)
		expect((err :: any).name).toBe("ValidationError")
		expect((err :: any).issues[1].path).toEqual({ "user", "name" })
		expect(tostring(err)).toContain("user.name")
		expect(tostring(err)).toContain("Expected string, received number")
	end)

	it("rejects nesting deeper than maxDepth", function()
		local schema: any = Schema.string()
		local value: any = "leaf"
		for _ = 1, 40 do
			schema = Schema.array(schema)
			value = { value }
		end
		local err = failure(schema.safeParse(value))
		expect(err.issues[1].code).toBe("max_depth")
		expect(#err.issues[1].path).toBe(32)

		local allowed: any = Schema.string()
		local allowedValue: any = "leaf"
		for _ = 1, 32 do
			allowed = Schema.array(allowed)
			allowedValue = { allowedValue }
		end
		expect(allowed.parse(allowedValue)).toEqual(allowedValue)

		local shallow: any = Schema.string()
		local shallowValue: any = "leaf"
		for _ = 1, 5 do
			shallow = Schema.array(shallow)
			shallowValue = { shallowValue }
		end
		local limited = failure(shallow.safeParse(shallowValue, { maxDepth = 4 }))
		expect(limited.issues[1].code).toBe("max_depth")
		expect(limited.issues[1].message).toContain("Maximum nesting depth of 4")
		expect(
			failure(Schema.array(Schema.string()).safeParse({ "a" }, { maxDepth = 0 })).issues[1].code
		).toBe("max_depth")
	end)

	it("rejects invalid parse options", function()
		expect(function()
			Schema.string().safeParse("a", { maxDepth = -1 })
		end).toThrow("non-negative integer")
		expect(function()
			Schema.string().safeParse("a", { maxStringLength = 1.5 })
		end).toThrow("non-negative integer")
	end)

	it("rejects non-table input for table schemas", function()
		expect(failure(Schema.object({}).safeParse("x")).issues[1].code).toBe("invalid_type")
		expect(failure(Schema.map(Schema.string(), Schema.string()).safeParse("x")).issues[1].code).toBe(
			"invalid_type"
		)
		expect(failure(Schema.array(Schema.string()).safeParse("x")).issues[1].code).toBe(
			"invalid_type"
		)
	end)

	it("exposes Roblox validators that reject non-Roblox values", function()
		expect(failure(Schema.Vector3().safeParse({ X = 1, Y = 2, Z = 3 })).issues[1].message).toContain(
			"Expected Vector3"
		)
		expect(failure(Schema.CFrame().safeParse({})).issues[1].message).toContain(
			"Expected CFrame"
		)
		expect(failure(Schema.Instance("Part").safeParse({ ClassName = "Part" })).issues[1].message).toContain(
			"Expected Instance"
		)
		expect(table.isfrozen(Schema.string())).toBe(true)
	end)
end)
