--!strict
local Harness = require("../harness")
local RoCha = require("../../src/RoCha")

Harness.describe("RoCha package", function()
	Harness.it("exports a semantic version string", function()
		Harness.expect(typeof(RoCha.VERSION)).toBe("string")
		Harness.expect(string.match(RoCha.VERSION, "^%d+%.%d+%.%d+$")).toBeType("string")
	end)

	Harness.it("freezes the root table", function()
		Harness.expect(table.isfrozen(RoCha)).toBe(true)
	end)
end)
