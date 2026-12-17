--!strict
local Harness = require("../harness")
local RoCha = require("../../src/RoCha")

local Guard = RoCha.Guard
local Schema = RoCha.Schema
local describe = Harness.describe
local it = Harness.it
local expect = Harness.expect

local function createEventRemote(name: string?)
	local remote: any = {
		Name = name or "TestEvent",
		listeners = {},
	}
	remote.OnServerEvent = {
		Connect = function(_self: any, callback: any)
			table.insert(remote.listeners, callback)
			local connection = {}
			function connection:Disconnect()
				local index = table.find(remote.listeners, callback)
				if index ~= nil then
					table.remove(remote.listeners, index)
				end
			end
			return connection
		end,
	}
	function remote:fire(player: any, ...: any)
		for _, listener in table.clone(self.listeners) do
			listener(player, ...)
		end
	end
	return remote
end

local function createFunctionRemote(name: string?)
	local remote: any = {
		Name = name or "TestFunction",
		ClassName = "RemoteFunction",
	}
	function remote:invoke(player: any, ...: any)
		return self.OnServerInvoke(player, ...)
	end
	return remote
end

local function fixedClock(start: number)
	local now = start
	return function()
		return now
	end, function(value: number)
		now = value
	end
end

describe("Guard argument validation", function()
	it("passes parsed arguments to event handlers", function()
		local remote = createEventRemote("Buy")
		local received: { any } = {}
		local lastGift: any = "unset"
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = {
				Schema.object({
					item = Schema.string({ min = 1 }),
					count = Schema.number({ integer = true, min = 1 }),
				}),
				Schema.boolean().optional(),
			},
		}, function(player: any, item: any, gift: any)
			received = { player, item, gift }
			lastGift = gift
			return "ok"
		end)

		remote:fire("player1", { item = "sword", count = 2 }, true)
		expect(received[1]).toBe("player1")
		expect(received[2]).toEqual({ item = "sword", count = 2 })
		expect(received[3]).toBe(true)
		expect(lastGift).toBe(true)
		remote:fire("player1", { item = "shield", count = 1 })
		expect(lastGift).toBe(nil)
		handle.disconnect()
	end)

	it("strips unknown object keys before handing arguments to the handler", function()
		local remote = createEventRemote("Strip")
		local seen: any = nil
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = { Schema.object({ name = Schema.string() }, { unknownKeys = "strip" }) },
		}, function(_player: any, value: any)
			seen = value
		end)
		remote:fire("p", { name = "Ada", injected = true })
		expect(seen).toEqual({ name = "Ada" })
		handle.disconnect()
	end)

	it("rejects wrong arguments and reports argument indices and paths", function()
		local remote = createEventRemote("Profile")
		local violations: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = {
				Schema.object({ name = Schema.string({ min = 1 }) }),
				Schema.number({ min = 0 }),
			},
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)

		local result = remote:fire("p", { name = "" }, -5)
		expect(result).toBe(nil)
		expect(calls).toBe(0)
		expect(#violations).toBe(1)
		local violation = violations[1]
		expect(violation.kind).toBe("invalid_arguments")
		expect(violation.remote).toBe("Profile")
		expect(violation.player).toBe("p")
		expect(#violation.issues).toBe(2)
		expect(violation.issues[1].argument).toBe(1)
		expect(violation.issues[1].path).toEqual({ "name" })
		expect(violation.issues[1].code).toBe("too_small")
		expect(violation.issues[2].argument).toBe(2)
		expect(violation.issues[2].code).toBe("too_small")
		handle.disconnect()
	end)

	it("rejects missing and extra arguments", function()
		local remote = createEventRemote("Args")
		local violations: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = { Schema.string(), Schema.number() },
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)

		remote:fire("p", "only one")
		expect(calls).toBe(0)
		expect(violations[1].issues[1].argument).toBe(2)
		expect(violations[1].issues[1].message).toContain("number")

		local silentResult = remote:fire("p", "ok", 5, "extra", "more")
		expect(silentResult).toBe(nil)
		expect(calls).toBe(0)
		expect(#violations[2].issues).toBe(2)
		expect(violations[2].issues[1].code).toBe("unexpected_argument")
		expect(violations[2].issues[1].argument).toBe(3)
		expect(violations[2].issues[2].argument).toBe(4)

		remote:fire("p", "ok", 5)
		expect(calls).toBe(1)
		handle.disconnect()
	end)

	it("accepts no client arguments when schemas are omitted", function()
		local remote = createEventRemote("Ping")
		local calls = 0
		local violations: { any } = {}
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)
		remote:fire("p")
		expect(calls).toBe(1)
		remote:fire("p", 1)
		expect(calls).toBe(1)
		expect(violations[1].kind).toBe("invalid_arguments")
		expect(violations[1].issues[1].argument).toBe(1)
		handle.disconnect()
	end)

	it("treats explicit trailing nil arguments as missing values", function()
		local remote = createEventRemote("NilArg")
		local calls = 0
		local violations: { any } = {}
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = { Schema.string() },
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)
		remote:fire("p", nil)
		expect(calls).toBe(0)
		expect(violations[1].issues[1].argument).toBe(1)
		expect(violations[1].issues[1].code).toBe("invalid_type")
		handle.disconnect()
	end)

	it("fails closed if a schema throws or returns malformed results", function()
		local remote = createEventRemote("BrokenSchema")
		local errors: { any } = {}
		local calls = 0
		local throwing = {
			parse = function()
				return nil
			end,
			safeParse = function()
				error("schema exploded")
			end,
		}
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = { throwing },
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		remote:fire("p", "x")
		expect(calls).toBe(0)
		expect(#errors).toBe(1)
		expect(errors[1].phase).toBe("schema")
		handle.disconnect()

		local malformed = {
			parse = function()
				return nil
			end,
			safeParse = function()
				return { weird = true }
			end,
		}
		local remote2 = createEventRemote("MalformedSchema")
		local handle2 = Guard.bindEvent(remote2, {
			rateLimit = false,
			schemas = { malformed },
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		remote2:fire("p", "x")
		expect(calls).toBe(0)
		expect(#errors).toBe(2)
		expect(errors[2].phase).toBe("schema")
		handle2.disconnect()
	end)
end)

describe("Guard rate limits", function()
	it("limits each player independently and refills over time", function()
		local remote = createEventRemote("Limited")
		local now, setNow = fixedClock(100)
		local violations: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			schemas = { Schema.number() },
			rateLimit = { maxCalls = 2, windowSeconds = 10 },
			clock = now,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)

		local playerA = { name = "A" }
		local playerB = { name = "B" }
		remote:fire(playerA, 1)
		remote:fire(playerA, 2)
		expect(calls).toBe(2)

		remote:fire(playerA, 3)
		expect(calls).toBe(2)
		expect(violations[1].kind).toBe("rate_limited")
		expect(violations[1].player).toBe(playerA)
		expect(violations[1].timestamp).toBe(100)

		-- Other players have their own bucket.
		remote:fire(playerB, 1)
		expect(calls).toBe(3)
		expect(#violations).toBe(1)

		-- At t=104, A has refilled 0.8 tokens: still limited.
		setNow(104)
		remote:fire(playerA, 4)
		expect(calls).toBe(3)
		expect(#violations).toBe(2)

		-- At t=105, A has 1 token and can make one call.
		setNow(105)
		remote:fire(playerA, 5)
		expect(calls).toBe(4)
		remote:fire(playerA, 6)
		expect(calls).toBe(4)
		expect(#violations).toBe(3)

		-- A full window restores the full bucket.
		setNow(115)
		remote:fire(playerA, 7)
		remote:fire(playerA, 8)
		remote:fire(playerA, 9)
		expect(calls).toBe(6)
		expect(#violations).toBe(4)

		-- Resetting a player clears only that player's bucket.
		handle.resetPlayer(playerA)
		remote:fire(playerA, 10)
		expect(calls).toBe(7)
		handle.disconnect()
	end)

	it("enforces a default limit of 30 calls per second", function()
		local remote = createEventRemote("DefaultLimit")
		local now = fixedClock(50)
		local violations: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			clock = now,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)
		for _ = 1, 30 do
			remote:fire("p")
		end
		remote:fire("p")
		expect(calls).toBe(30)
		expect(violations[1].kind).toBe("rate_limited")
		handle.disconnect()
	end)

	it("checks rate limits before schema validation and permission checks", function()
		local remote = createEventRemote("Order")
		local now = fixedClock(1)
		local violations: { any } = {}
		local permissionCalls = 0
		local handle = Guard.bindEvent(remote, {
			clock = now,
			rateLimit = { maxCalls = 1, windowSeconds = 60 },
			schemas = { Schema.string() },
			permission = function()
				permissionCalls += 1
				return true
			end,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function() end)

		-- The invalid call consumes the single token; the next call is rate limited.
		remote:fire("p", 123)
		expect(permissionCalls).toBe(0)
		expect(violations[1].kind).toBe("invalid_arguments")

		remote:fire("p", "valid")
		expect(permissionCalls).toBe(0)
		expect(violations[2].kind).toBe("rate_limited")

		handle.disconnect()
	end)

	it("can disable rate limiting", function()
		local remote = createEventRemote("Unlimited")
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			clock = fixedClock(0),
		}, function()
			calls += 1
		end)
		for _ = 1, 100 do
			remote:fire("p")
		end
		expect(calls).toBe(100)
		handle.disconnect()
	end)

	it("fails closed and reports clock failures", function()
		local remote = createEventRemote("BadClock")
		local errors: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			rateLimit = { maxCalls = 1, windowSeconds = 1 },
			clock = function()
				return 0 / 0
			end,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		remote:fire("p")
		expect(calls).toBe(0)
		expect(errors[1].phase).toBe("clock")

		local throwingRemote = createEventRemote("ThrowingClock")
		local handle2 = Guard.bindEvent(throwingRemote, {
			rateLimit = { maxCalls = 1, windowSeconds = 1 },
			clock = function(): number
				error("clock broke")
			end,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		throwingRemote:fire("p")
		expect(calls).toBe(0)
		expect(errors[2].phase).toBe("clock")
		handle.disconnect()
		handle2.disconnect()
	end)

	it("rejects missing callers without touching bucket keys", function()
		local remote = createEventRemote("NoCaller")
		local violations: { any } = {}
		local handle = Guard.bindEvent(remote, {
			clock = fixedClock(1),
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function() end)
		remote:fire(nil)
		expect(violations[1].kind).toBe("invalid_caller")
		expect(violations[1].player).toBe(nil)
		handle.disconnect()
	end)
end)

describe("Guard permissions and error handling", function()
	it("calls permission with parsed arguments and denies non-true results", function()
		local remote = createEventRemote("Admin")
		local violations: { any } = {}
		local calls = 0
		local seenArgs: any = nil
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = {
				Schema.object({ action = Schema.string() }, { unknownKeys = "strip" }),
			},
			permission = function(player: any, args: any)
				seenArgs = args
				return player == "admin"
			end,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function()
			calls += 1
		end)

		remote:fire("guest", { action = "ban", extra = 1 })
		expect(calls).toBe(0)
		expect(seenArgs[1]).toEqual({ action = "ban" })
		expect(violations[1].kind).toBe("permission_denied")
		expect(violations[1].remote).toBe("Admin")

		remote:fire("admin", { action = "ban" })
		expect(calls).toBe(1)
		expect(#violations).toBe(1)
		handle.disconnect()
	end)

	it("fails closed when permission returns a non-boolean or throws", function()
		local remote = createEventRemote("Truthy")
		local violations: { any } = {}
		local errors: { any } = {}
		local calls = 0
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			permission = function(): any
				return "yes"
			end,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		remote:fire("p")
		expect(calls).toBe(0)
		expect(violations[1].kind).toBe("permission_denied")
		handle.disconnect()

		local throwing = createEventRemote("ThrowingPermission")
		local handle2 = Guard.bindEvent(throwing, {
			rateLimit = false,
			permission = function(): boolean
				error("permission database offline")
			end,
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			calls += 1
		end)
		throwing:fire("p")
		expect(calls).toBe(0)
		expect(#violations).toBe(1)
		expect(#errors).toBe(1)
		expect(errors[1].phase).toBe("permission")
		expect(errors[1].message).toContain("offline")
		handle2.disconnect()
	end)

	it("catches handler errors, reports them, and returns nil", function()
		local remote = createEventRemote("Crash")
		local errors: { any } = {}
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function()
			error("handler bug")
		end)
		local first, second = remote:fire("p")
		expect(first).toBe(nil)
		expect(second).toBe(nil)
		expect(#errors).toBe(1)
		expect(errors[1].phase).toBe("handler")
		expect(errors[1].message).toContain("handler bug")
		expect(errors[1].remote).toBe("Crash")
		handle.disconnect()
	end)

	it("reports onViolation callback failures through onError", function()
		local remote = createEventRemote("BadReporter")
		local errors: { any } = {}
		local handle = Guard.bindEvent(remote, {
			rateLimit = false,
			schemas = { Schema.string() },
			onViolation = function()
				error("reporter bug")
			end,
			onError = function(report: any)
				table.insert(errors, report)
			end,
		}, function() end)
		remote:fire("p", 5)
		expect(#errors).toBe(1)
		expect(errors[1].phase).toBe("onViolation")
		expect(errors[1].message).toContain("reporter bug")
		handle.disconnect()
	end)
end)

describe("Guard remote bindings", function()
	it("binds RemoteEvents, disconnects, and supports repeated disconnect", function()
		local remote = createEventRemote("Toggle")
		local calls = 0
		local handle = Guard.bind(remote, { rateLimit = false }, function()
			calls += 1
		end)
		remote:fire("p")
		expect(calls).toBe(1)
		handle.disconnect()
		handle.disconnect()
		remote:fire("p")
		expect(calls).toBe(1)
	end)

	it("binds RemoteFunctions, returns handler values, and restores previous callbacks", function()
		local remote = createFunctionRemote("Double")
		local original = function(_player: any, n: number)
			return n * 2
		end
		remote.OnServerInvoke = original
		local handle = Guard.bind(remote, {
			rateLimit = false,
			schemas = { Schema.number() },
		}, function(_player: any, n: number)
			return n + 1
		end)
		expect(remote.OnServerInvoke).notToBe(original)
		expect(remote:invoke("p", 4)).toBe(5)
		expect(remote:invoke("p", "bad")).toBe(nil)
		handle.disconnect()
		expect(remote.OnServerInvoke).toBe(original)
		expect(remote:invoke("p", 4)).toBe(8)
		handle.disconnect()
		expect(remote.OnServerInvoke).toBe(original)
	end)

	it("detects RemoteFunctions without ClassName through an existing OnServerInvoke", function()
		local remote: any = {}
		local previous = function()
			return "old"
		end
		remote.OnServerInvoke = previous
		local handle = Guard.bind(remote, { rateLimit = false }, function()
			return "new"
		end)
		expect(remote.OnServerInvoke("p")).toBe("new")
		handle.disconnect()
		expect(remote.OnServerInvoke).toBe(previous)
	end)

	it("does not restore an overridden callback on disconnect", function()
		local remote = createFunctionRemote("Override")
		local handle = Guard.bindFunction(remote, { rateLimit = false }, function()
			return "guarded"
		end)
		local replacement = function()
			return "replacement"
		end
		remote.OnServerInvoke = replacement
		handle.disconnect()
		expect(remote.OnServerInvoke).toBe(replacement)
	end)

	it("uses an explicit report name or fallback label", function()
		local remote = createEventRemote("Original")
		local violations: { any } = {}
		local handle = Guard.bind(remote, {
			rateLimit = false,
			name = "CustomName",
			schemas = { Schema.string() },
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function() end)
		remote:fire("p", 1)
		expect(violations[1].remote).toBe("CustomName")
		handle.disconnect()

		local unnamed = createEventRemote()
		unnamed.Name = nil
		local handle2 = Guard.bindEvent(unnamed, {
			rateLimit = false,
			schemas = { Schema.string() },
			onViolation = function(violation: any)
				table.insert(violations, violation)
			end,
		}, function() end)
		unnamed:fire("p", 1)
		expect(violations[2].remote).toBe("<remote>")
		handle2.disconnect()
	end)

	it("validates configuration eagerly", function()
		local remote = createEventRemote("Config")
		expect(function()
			Guard.bindEvent(nil :: any, {}, function() end)
		end).toThrow("remote")
		expect(function()
			Guard.bindEvent({}, {}, function() end)
		end).toThrow("OnServerEvent")
		expect(function()
			Guard.bindEvent(remote, {}, "nope" :: any)
		end).toThrow("handler")
		expect(function()
			Guard.bindEvent(remote, { schemas = "nope" :: any }, function() end)
		end).toThrow("schemas")
		expect(function()
			Guard.bindEvent(
				remote,
				{ schemas = { [1] = Schema.string(), [3] = Schema.string() } },
				function() end
			)
		end).toThrow("dense")
		expect(function()
			Guard.bindEvent(remote, { schemas = { "not a schema" :: any } }, function() end)
		end).toThrow("not a RoCha Schema")
		expect(function()
			Guard.bindEvent(remote, { rateLimit = { maxCalls = 0 } }, function() end)
		end).toThrow("maxCalls")
		expect(function()
			Guard.bindEvent(
				remote,
				{ rateLimit = { maxCalls = 2, windowSeconds = 0 } },
				function() end
			)
		end).toThrow("windowSeconds")
		expect(function()
			Guard.bindEvent(remote, { rateLimit = "fast" :: any }, function() end)
		end).toThrow("rateLimit")
		expect(function()
			Guard.bindEvent(remote, { permission = 5 :: any }, function() end)
		end).toThrow("permission")
		expect(function()
			Guard.bindEvent(remote, { clock = 5 :: any }, function() end)
		end).toThrow("clock")
		expect(function()
			Guard.bindEvent(remote, { onViolation = 5 :: any }, function() end)
		end).toThrow("onViolation")
		expect(function()
			Guard.bindEvent(remote, { onError = 5 :: any }, function() end)
		end).toThrow("onError")
		expect(function()
			Guard.bindEvent(remote, { name = "" }, function() end)
		end).toThrow("name")
		expect(function()
			Guard.bindEvent(remote, false :: any, function() end)
		end).toThrow("options")
	end)
end)
