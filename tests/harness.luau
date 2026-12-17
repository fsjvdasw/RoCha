--!strict
-- A small dependency-free test harness shared by the Lune and Roblox runners.

export type TestCase = {
	name: string,
	fn: () -> (),
}

export type TestFailure = {
	name: string,
	message: string,
}

export type RunResult = {
	passed: number,
	failed: number,
	failures: { TestFailure },
}

export type Matchers = {
	toBe: (expected: any) -> (),
	notToBe: (expected: any) -> (),
	toBeType: (expected: string) -> (),
	toEqual: (expected: any) -> (),
	notToEqual: (expected: any) -> (),
	toContain: (needle: any) -> (),
	toThrow: (substring: string?) -> (),
}

local Harness = {}

local suites: { string } = {}
local tests: { TestCase } = {}

local function fail(message: string): never
	error(message, 0)
end

local function describeValue(value: any, depth: number?): string
	local level = depth or 0
	local valueType = typeof(value)
	if valueType == "string" then
		return string.format("%q", value)
	elseif valueType == "buffer" then
		return `buffer(len={buffer.len(value)})`
	elseif valueType == "table" then
		if level >= 2 then
			return "{...}"
		end
		local parts: { string } = {}
		local count = 0
		for key, item in pairs(value) do
			count += 1
			if count > 8 then
				table.insert(parts, "...")
				break
			end
			local keyText = if type(key) == "string" then key else `[{tostring(key)}]`
			table.insert(parts, `{keyText} = {describeValue(item, level + 1)}`)
		end
		return "{ " .. table.concat(parts, ", ") .. " }"
	end
	return tostring(value)
end

local function deepEqual(a: any, b: any, seen: { [any]: any }?): boolean
	if rawequal(a, b) then
		return true
	end
	local typeA = typeof(a)
	if typeA ~= typeof(b) then
		return false
	end
	if typeA == "number" then
		-- Treat NaN as equal to NaN so assertions report useful messages.
		return a ~= a and b ~= b
	end
	if typeA == "buffer" then
		local length = buffer.len(a)
		if length ~= buffer.len(b) then
			return false
		end
		for i = 0, length - 1 do
			if buffer.readu8(a, i) ~= buffer.readu8(b, i) then
				return false
			end
		end
		return true
	end
	if typeA ~= "table" then
		return a == b
	end
	local seenMap = if seen ~= nil then seen else {}
	local existing = seenMap[a]
	if existing ~= nil then
		return existing == b
	end
	seenMap[a] = b
	for key, value in pairs(a) do
		if not deepEqual(value, b[key], seenMap) then
			return false
		end
	end
	for key in pairs(b) do
		if a[key] == nil then
			return false
		end
	end
	return true
end

--[=[
	Groups related tests under a shared name.

	@param name string -- Name of the group.
	@param fn () -> () -- Callback that registers tests with `it`.
]=]
function Harness.describe(name: string, fn: () -> ())
	table.insert(suites, name)
	local ok, err = xpcall(fn, debug.traceback)
	local path = table.concat(suites, " > ")
	table.remove(suites)
	if not ok then
		table.insert(tests, {
			name = path .. " (suite setup)",
			fn = function()
				error(err, 0)
			end,
		})
	end
end

--[=[
	Registers a single test. The test passes if the callback returns without
	throwing.

	@param name string -- Name of the test.
	@param fn () -> () -- Test body.
]=]
function Harness.it(name: string, fn: () -> ())
	local prefix = if #suites > 0 then table.concat(suites, " > ") .. " > " else ""
	table.insert(tests, { name = prefix .. name, fn = fn })
end

--[=[
	Creates an assertion object for a value.

	@param value any -- The value under test.
	@return Matchers -- Matcher functions that throw when an assertion fails.
]=]
function Harness.expect(value: any): Matchers
	return {
		toBe = function(expected: any)
			if value ~= expected then
				fail(`expected {describeValue(value)} to be {describeValue(expected)}`)
			end
		end,
		notToBe = function(expected: any)
			if value == expected then
				fail(`expected {describeValue(value)} not to be {describeValue(expected)}`)
			end
		end,
		toBeType = function(expected: string)
			if typeof(value) ~= expected then
				fail(`expected type {expected}, got {typeof(value)} ({describeValue(value)})`)
			end
		end,
		toEqual = function(expected: any)
			if not deepEqual(value, expected) then
				fail(`expected {describeValue(value)} to deeply equal {describeValue(expected)}`)
			end
		end,
		notToEqual = function(expected: any)
			if deepEqual(value, expected) then
				fail(`expected value not to deeply equal {describeValue(expected)}`)
			end
		end,
		toContain = function(needle: any)
			local valueType = typeof(value)
			if valueType == "string" then
				if typeof(needle) ~= "string" then
					fail(`toContain on a string needs a string needle, got {typeof(needle)}`)
				end
				if string.find(value, needle, 1, true) == nil then
					fail(`expected {describeValue(value)} to contain {describeValue(needle)}`)
				end
			elseif valueType == "table" then
				for _, item in pairs(value) do
					if deepEqual(item, needle) then
						return
					end
				end
				fail(
					`expected table to contain {describeValue(needle)}; got {describeValue(value)}`
				)
			else
				fail(`toContain expects a string or table, got {valueType}`)
			end
		end,
		toThrow = function(substring: string?)
			if typeof(value) ~= "function" then
				fail(`toThrow expects a function, got {typeof(value)}`)
			end
			local ok, err = pcall(value)
			if ok then
				fail("expected function to throw, but it returned normally")
			end
			if substring ~= nil and string.find(tostring(err), substring, 1, true) == nil then
				fail(
					`expected error containing {describeValue(substring)}, got {describeValue(
						tostring(err)
					)}`
				)
			end
		end,
	}
end

--[=[
	Runs every registered test and prints a line for each result.

	@return RunResult -- Counts and failure details for the run.
]=]
function Harness.run(): RunResult
	local passed = 0
	local failed = 0
	local failures: { TestFailure } = {}
	for _, test in tests do
		local ok, err = xpcall(test.fn, debug.traceback)
		if ok then
			passed += 1
			print(`PASS  {test.name}`)
		else
			failed += 1
			local message = tostring(err)
			table.insert(failures, { name = test.name, message = message })
			print(`FAIL  {test.name}`)
			print(`      {message}`)
		end
	end
	print(`{passed} passed, {failed} failed`)
	return { passed = passed, failed = failed, failures = failures }
end

return Harness
