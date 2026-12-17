--!strict
-- Runs inside Roblox Studio only (needs game, ReplicatedStorage, and Roblox datatypes).

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local testsFolder = ReplicatedStorage:WaitForChild("RoChaTests")

local harnessInstance = testsFolder:WaitForChild("Harness") :: ModuleScript
local Harness = require(harnessInstance)

local rochaInstance = ReplicatedStorage:WaitForChild("RoCha") :: ModuleScript
local RoCha = require(rochaInstance)
local Schema = RoCha.Schema

local function failure(result: any): any
	if result.success then
		error("Expected failure, but parsing succeeded", 0)
	end
	return result.error
end

Harness.describe("RoCha (Studio)", function()
	Harness.it("loads as a ModuleScript and exports VERSION", function()
		Harness.expect(RoCha.VERSION).toBeType("string")
	end)

	Harness.it("accepts valid Vector3 values and rejects non-Vector3 values", function()
		local vector = Vector3.new(1, -2, 3.5)
		Harness.expect(Schema.Vector3().parse(vector)).toBe(vector)
		Harness.expect(failure(Schema.Vector3().safeParse("nope")).issues[1].message)
			.toContain("Expected Vector3")
	end)

	Harness.it("accepts valid CFrame values and rejects non-CFrame values", function()
		local cf = CFrame.new(1, 2, 3)
		Harness.expect(Schema.CFrame().parse(cf)).toBe(cf)
		Harness.expect(failure(Schema.CFrame().safeParse({})).issues[1].message)
			.toContain("Expected CFrame")
	end)

	Harness.it("validates Instances by class name with IsA and exact modes", function()
		local part = Instance.new("Part")
		local folder = Instance.new("Folder")

		Harness.expect(Schema.Instance().parse(part)).toBe(part)
		Harness.expect(Schema.Instance("Part").parse(part)).toBe(part)
		Harness.expect(Schema.Instance("BasePart").parse(part)).toBe(part)
		Harness.expect(Schema.Instance("BasePart", { exact = true }).safeParse(part).success)
			.toBe(false)
		Harness.expect(Schema.Instance("Part", { exact = true }).parse(part)).toBe(part)
		Harness.expect(failure(Schema.Instance("Part").safeParse(folder)).issues[1].code)
			.toBe("invalid_type")

		part:Destroy()
		folder:Destroy()
	end)

	Harness.it("reports nested error paths through object schemas", function()
		local schema = Schema.object({
			position = Schema.Vector3(),
			look = Schema.CFrame(),
			target = Schema.Instance("BasePart"),
		})
		local result =
			schema.safeParse({ position = Vector3.new(0, 0, 0), look = "bad", target = nil })
		local err = failure(result)
		Harness.expect(#err.issues).toBe(2)
		Harness.expect(err.issues[1].path).toEqual({ "look" })
		Harness.expect(err.issues[2].path).toEqual({ "target" })
	end)
end)
