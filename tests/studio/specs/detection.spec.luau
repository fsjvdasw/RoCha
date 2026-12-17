--!strict
-- Compact Detection checks that run inside Roblox Studio.

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local testsFolder = ReplicatedStorage:WaitForChild("RoChaTests")
local harnessInstance = testsFolder:WaitForChild("Harness") :: ModuleScript
local Harness = require(harnessInstance)

local rochaInstance = ReplicatedStorage:WaitForChild("RoCha") :: ModuleScript
local RoCha = require(rochaInstance)
local Detection = RoCha.Detection

local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

describe("Detection in Roblox Studio", function()
	it("exports frozen Detection hooks", function()
		expect(table.isfrozen(Detection)).toBe(true)
		expect(table.isfrozen(RoCha)).toBe(true)
		expect(typeof(Detection.honeypot)).toBe("function")
		expect(typeof(Detection.watchFunction)).toBe("function")
	end)

	it("reports honeypot calls once with frozen reports", function()
		local reports: { any } = {}
		local trap = Detection.honeypot({
			label = "studioDecoy",
			onDetect = function(report)
				table.insert(reports, report)
			end,
		})
		expect((trap :: any)("x")).toBe(nil)
		expect((trap :: any)()).toBe(nil)
		expect(#reports).toBe(1)
		local report = reports[1]
		expect(table.isfrozen(report)).toBe(true)
		expect(table.isfrozen(report.details)).toBe(true)
		expect(report.kind).toBe("honeypot_call")
		expect(report.method).toBe("honeypot")
		expect(report.confidence).toBe("medium")
		expect(report.details.argumentCount).toBe(1)
	end)

	it("watches functions, forwards results, and restores on disconnect", function()
		local reports: { any } = {}
		local owner: any = {
			add = function(a: number, b: number)
				return a + b
			end,
		}
		local original = owner.add
		local handle = Detection.watchFunction(owner, "add", {
			confidence = "high",
			onDetect = function(report)
				table.insert(reports, report)
			end,
		})
		expect(owner.add(2, 3)).toBe(5)
		expect(#reports).toBe(1)
		expect(reports[1].kind).toBe("function_called")
		expect(reports[1].method).toBe("watchFunction")
		expect(reports[1].confidence).toBe("high")
		expect(reports[1].details.key).toBe("add")
		handle.disconnect()
		expect(owner.add == original).toBe(true)
		expect(owner.add(4, 5)).toBe(9)
		expect(#reports).toBe(1)
	end)

	it("validates options and targets", function()
		expect(function()
			Detection.honeypot(nil :: any)
		end).toThrow("options must be a table")
		expect(function()
			Detection.watchFunction({ value = 1 }, "value", {
				onDetect = function() end,
			})
		end).toThrow("must be a function")
	end)
end)
