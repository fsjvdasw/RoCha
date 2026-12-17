--!strict
local Harness = require("../harness")
local RoCha = require("../../src/RoCha")

local Detection = RoCha.Detection
local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function collecting(): ((any) -> (), { any })
	local reports: { any } = {}
	local function collect(report: any)
		table.insert(reports, report)
	end
	return collect, reports
end

describe("Detection namespace", function()
	it("is exported, frozen, and exposes its two functions", function()
		expect(typeof(Detection)).toBe("table")
		expect(table.isfrozen(Detection)).toBe(true)
		expect(typeof(Detection.honeypot)).toBe("function")
		expect(typeof(Detection.watchFunction)).toBe("function")
	end)
end)

describe("Detection.honeypot", function()
	it("reports once by default with frozen report and details", function()
		local onDetect, reports = collecting()
		local trap = Detection.honeypot({ onDetect = onDetect })
		expect(typeof(trap)).toBe("function")
		expect((trap :: any)()).toBe(nil)
		expect((trap :: any)("extra", nil, 3)).toBe(nil)
		expect(#reports).toBe(1)

		local report = reports[1]
		expect(table.isfrozen(report)).toBe(true)
		expect(table.isfrozen(report.details)).toBe(true)
		expect(report.kind).toBe("honeypot_call")
		expect(report.method).toBe("honeypot")
		expect(report.confidence).toBe("medium")
		expect(report.message).toBe('Honeypot "honeypot" was called')
		expect(report.details).toEqual({
			label = "honeypot",
			argumentCount = 0,
		})
	end)

	it(
		"supports custom options, reports every call with once = false, and copies options",
		function()
			local onDetect, reports = collecting()
			local options: any = {
				onDetect = onDetect,
				kind = "decoy_touched",
				confidence = "high",
				once = false,
				label = "internalDebug",
			}
			local trap = Detection.honeypot(options)
			-- Mutating the caller's table afterwards must not affect the trap.
			options.kind = "mutated"
			options.confidence = "low"
			options.onDetect = function()
				error("mutated callback must not run")
			end

			expect((trap :: any)()).toBe(nil)
			expect((trap :: any)("a", nil, 3)).toBe(nil)
			expect(#reports).toBe(2)
			expect(reports[1].kind).toBe("decoy_touched")
			expect(reports[1].confidence).toBe("high")
			expect(reports[1].method).toBe("honeypot")
			expect(reports[1].message).toBe('Honeypot "internalDebug" was called')
			expect(reports[1].details).toEqual({
				label = "internalDebug",
				argumentCount = 0,
			})
			expect(reports[2].details).toEqual({
				label = "internalDebug",
				argumentCount = 3,
			})
		end
	)

	it("swallows onDetect errors and still consumes the once flag", function()
		local calls = 0
		local trap = Detection.honeypot({
			onDetect = function()
				calls += 1
				error("callback failure")
			end,
		})
		expect((trap :: any)()).toBe(nil)
		expect((trap :: any)()).toBe(nil)
		expect(calls).toBe(1)
	end)

	it("validates options", function()
		local onDetect = function() end
		expect(function()
			Detection.honeypot(nil :: any)
		end).toThrow("options must be a table")
		expect(function()
			Detection.honeypot({} :: any)
		end).toThrow("requires an onDetect function")
		expect(function()
			Detection.honeypot({ onDetect = "nope" } :: any)
		end).toThrow("requires an onDetect function")
		expect(function()
			Detection.honeypot({ onDetect = onDetect, kind = "" })
		end).toThrow("kind must be a non-empty string")
		expect(function()
			Detection.honeypot({ onDetect = onDetect, kind = 5 } :: any)
		end).toThrow("kind must be a non-empty string")
		expect(function()
			Detection.honeypot({ onDetect = onDetect, confidence = "certain" } :: any)
		end).toThrow('confidence must be "low", "medium", or "high"')
		expect(function()
			Detection.honeypot({ onDetect = onDetect, confidence = 5 } :: any)
		end).toThrow('confidence must be "low", "medium", or "high"')
		expect(function()
			Detection.honeypot({ onDetect = onDetect, once = "yes" } :: any)
		end).toThrow("once must be a boolean")
		expect(function()
			Detection.honeypot({ onDetect = onDetect, label = "" })
		end).toThrow("label must be a non-empty string")
		expect(function()
			Detection.honeypot({ onDetect = onDetect, label = false } :: any)
		end).toThrow("label must be a non-empty string")
	end)
end)

describe("Detection.watchFunction", function()
	it("wraps a function, forwards arguments and all results, and reports once", function()
		local onDetect, reports = collecting()
		local calls = 0
		local target: any = {
			combine = function(a: number, b: number, c: number)
				calls += 1
				return a + b, c, "third"
			end,
		}
		local original = target.combine
		local handle = Detection.watchFunction(target, "combine", { onDetect = onDetect })
		expect(table.isfrozen(handle)).toBe(true)
		expect(table.isfrozen(handle :: any)).toBe(true)
		expect(target.combine == original).toBe(false)

		local first, second, third, fourth = target.combine(2, 3, "extra")
		expect(first).toBe(5)
		expect(second).toBe("extra")
		expect(third).toBe("third")
		expect(fourth).toBe(nil)
		expect(calls).toBe(1)
		expect(#reports).toBe(1)

		local report = reports[1]
		expect(table.isfrozen(report)).toBe(true)
		expect(table.isfrozen(report.details)).toBe(true)
		expect(report.kind).toBe("function_called")
		expect(report.method).toBe("watchFunction")
		expect(report.confidence).toBe("low")
		expect(report.message).toBe('Watched function "combine" was called')
		expect(report.details).toEqual({
			label = "combine",
			key = "combine",
			argumentCount = 3,
		})

		-- The second call still forwards but does not report because once is true.
		expect(target.combine(1, 2, 3)).toBe(3)
		expect(calls).toBe(2)
		expect(#reports).toBe(1)
	end)

	it("supports custom kind, confidence, label, and once = false", function()
		local onDetect, reports = collecting()
		local target: any = {
			double = function(value: number)
				return value * 2
			end,
		}
		local handle = Detection.watchFunction(target, "double", {
			onDetect = onDetect,
			kind = "watched_double",
			confidence = "high",
			once = false,
			label = "math.double",
		})
		expect(target.double(4)).toBe(8)
		expect(target.double(5)).toBe(10)
		expect(#reports).toBe(2)
		expect(reports[1].kind).toBe("watched_double")
		expect(reports[1].confidence).toBe("high")
		expect(reports[1].method).toBe("watchFunction")
		expect(reports[1].message).toBe('Watched function "math.double" was called')
		expect(reports[1].details).toEqual({
			label = "math.double",
			key = "double",
			argumentCount = 1,
		})
		expect(reports[2].details.argumentCount).toBe(1)
		handle.disconnect()
	end)

	it("swallows onDetect errors and still forwards the call", function()
		local target: any = {
			greet = function(name: string)
				return "hi " .. name
			end,
		}
		local hits = 0
		local handle = Detection.watchFunction(target, "greet", {
			once = false,
			onDetect = function()
				hits += 1
				error("report failed")
			end,
		})
		expect(target.greet("Ada")).toBe("hi Ada")
		expect(target.greet("Grace")).toBe("hi Grace")
		expect(hits).toBe(2)
		handle.disconnect()
	end)

	it("disconnect restores the original function and is idempotent", function()
		local onDetect, reports = collecting()
		local target: any = {
			run = function()
				return "original"
			end,
		}
		local original = target.run
		local handle = Detection.watchFunction(target, "run", { onDetect = onDetect })
		expect(target.run == original).toBe(false)
		expect(target.run()).toBe("original")
		expect(#reports).toBe(1)

		handle.disconnect()
		expect(target.run == original).toBe(true)
		expect(target.run()).toBe("original")
		expect(#reports).toBe(1)
		handle.disconnect()
		expect(target.run == original).toBe(true)
	end)

	it("disconnect leaves a replacement function untouched", function()
		local reports = 0
		local target: any = {
			run = function()
				return "original"
			end,
		}
		local handle = Detection.watchFunction(target, "run", {
			onDetect = function()
				reports += 1
			end,
		})
		local replacement = function()
			return "replacement"
		end
		target.run = replacement
		handle.disconnect()
		expect(target.run == replacement).toBe(true)
		expect(target.run()).toBe("replacement")
		expect(reports).toBe(0)
	end)

	it("validates owner, key, target, options, and assignability", function()
		local onDetect = function() end
		expect(function()
			Detection.watchFunction(nil :: any, "f", { onDetect = onDetect })
		end).toThrow("owner must be a table or object")
		expect(function()
			Detection.watchFunction("table" :: any, "f", { onDetect = onDetect })
		end).toThrow("owner must be a table or object")
		expect(function()
			Detection.watchFunction(5 :: any, "f", { onDetect = onDetect })
		end).toThrow("owner must be a table or object")
		expect(function()
			Detection.watchFunction({ f = function() end }, "" :: any, { onDetect = onDetect })
		end).toThrow("key must be a non-empty string")
		expect(function()
			Detection.watchFunction({ f = function() end }, 5 :: any, { onDetect = onDetect })
		end).toThrow("key must be a non-empty string")

		expect(function()
			Detection.watchFunction({ value = 5 }, "value", { onDetect = onDetect })
		end).toThrow('target owner["value"] must be a function')
		expect(function()
			Detection.watchFunction({ f = function() end }, "missing", { onDetect = onDetect })
		end).toThrow('target owner["missing"] must be a function')

		local target = { f = function() end }
		expect(function()
			Detection.watchFunction(target, "f", nil :: any)
		end).toThrow("options must be a table")
		expect(function()
			Detection.watchFunction(target, "f", {} :: any)
		end).toThrow("requires an onDetect function")
		expect(function()
			Detection.watchFunction(target, "f", {
				onDetect = onDetect,
				kind = "",
			})
		end).toThrow("kind must be a non-empty string")
		expect(function()
			Detection.watchFunction(
				target,
				"f",
				{
					onDetect = onDetect,
					confidence = "unsure",
				} :: any
			)
		end).toThrow('confidence must be "low", "medium", or "high"')
		expect(function()
			Detection.watchFunction(
				target,
				"f",
				{
					onDetect = onDetect,
					once = 1,
				} :: any
			)
		end).toThrow("once must be a boolean")
		expect(function()
			Detection.watchFunction(target, "f", {
				onDetect = onDetect,
				label = "",
			})
		end).toThrow("label must be a non-empty string")

		local frozen = table.freeze({ f = function() end })
		expect(function()
			Detection.watchFunction(frozen, "f", { onDetect = onDetect })
		end).toThrow('could not replace owner["f"]')

		local throwing = setmetatable({}, {
			__index = function()
				error("read boom")
			end,
		})
		expect(function()
			Detection.watchFunction(throwing, "f", { onDetect = onDetect })
		end).toThrow('could not read owner["f"]')
	end)
end)
