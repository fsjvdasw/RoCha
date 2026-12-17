--!strict

--[=[
	@class Guard
	Server-side helpers for wiring untrusted remotes safely.

	Guard wraps a `RemoteEvent` or `RemoteFunction` callback and, for every
	invocation, applies (in order): a per-player rate limit, positional schema
	validation of every argument (extra arguments are rejected), an optional
	permission callback, and finally the handler. Rejections are reported
	through `onViolation`; server-side exceptions are reported through
	`onError` and fail closed.

	Guard is a building block, not an anti-cheat. It only validates what a
	remote receives and never trusts the client. It also does not know your
	game rules; permission callbacks must be supplied by the server.
]=]
local Guard = {}

export type Path = { string | number }

export type RateLimitOptions = {
	maxCalls: number?, -- Bucket capacity, default 30. Must be a positive integer.
	windowSeconds: number?, -- Seconds to refill a full bucket, default 1. Must be > 0.
}

export type ViolationKind =
	"invalid_arguments"
	| "invalid_caller"
	| "rate_limited"
	| "permission_denied"

export type ViolationIssue = {
	argument: number,
	code: string,
	path: Path,
	message: string,
}

export type Violation = {
	kind: ViolationKind,
	remote: string,
	player: any,
	message: string,
	timestamp: number,
	issues: { ViolationIssue }?,
}

export type ErrorPhase = "permission" | "handler" | "clock" | "schema" | "onViolation" | "onError"

export type ErrorReport = {
	remote: string,
	player: any,
	phase: ErrorPhase,
	message: string,
	raw: any,
}

export type SchemaLike = {
	safeParse: (value: any) -> any,
	parse: (value: any) -> any,
}

export type Handler = (player: any, ...any) -> ...any

export type PermissionCallback = (player: any, parsedArgs: { any }) -> boolean

export type GuardOptions = {
	schemas: { SchemaLike }?, -- Positional schemas for client arguments. Omitted means zero arguments are accepted.
	permission: PermissionCallback?, -- Return `true` to allow. Other results and errors deny.
	rateLimit: (RateLimitOptions | false)?, -- `false` disables limiting; nil uses 30 calls per second.
	onViolation: ((violation: Violation) -> ())?, -- Called for client-caused rejections.
	onError: ((report: ErrorReport) -> ())?, -- Called for server-side errors. Defaults to `warn`.
	clock: (() -> number)?, -- Monotonic clock in seconds. Defaults to `os.clock`.
	name: string?, -- Name used in reports. Defaults to the remote's `Name`.
}

export type GuardHandle = {
	disconnect: () -> (),
	resetPlayer: (player: any) -> (),
}

type RateLimitConfig = {
	maxCalls: number,
	windowSeconds: number,
}

type Bucket = {
	tokens: number,
	lastRefill: number,
}

local DEFAULT_RATE_LIMIT: RateLimitConfig = {
	maxCalls = 30,
	windowSeconds = 1,
}

local function isFiniteNumber(value: any): boolean
	return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

local function validateRateLimit(options: RateLimitOptions | false | nil): RateLimitConfig?
	if options == false then
		return nil
	elseif options == nil then
		return DEFAULT_RATE_LIMIT
	elseif type(options) ~= "table" then
		error("Guard rateLimit must be a table or false", 0)
	end
	local maxCalls = if options.maxCalls ~= nil
		then options.maxCalls
		else DEFAULT_RATE_LIMIT.maxCalls
	local windowSeconds = if options.windowSeconds ~= nil
		then options.windowSeconds
		else DEFAULT_RATE_LIMIT.windowSeconds
	if type(maxCalls) ~= "number" or maxCalls ~= maxCalls or maxCalls < 1 or maxCalls % 1 ~= 0 then
		error("Guard rateLimit.maxCalls must be a positive integer", 0)
	end
	if not isFiniteNumber(windowSeconds) or windowSeconds <= 0 then
		error("Guard rateLimit.windowSeconds must be a positive finite number", 0)
	end
	return { maxCalls = maxCalls, windowSeconds = windowSeconds }
end

local function validateSchemas(schemas: any): { SchemaLike }
	if schemas == nil then
		return {}
	end
	if type(schemas) ~= "table" then
		error("Guard schemas must be an array of schemas", 0)
	end
	local count = #schemas
	local seen = 0
	for key in pairs(schemas) do
		if type(key) ~= "number" or key < 1 or key > count or key % 1 ~= 0 then
			error("Guard schemas must be a dense array of schemas", 0)
		end
		seen += 1
	end
	if seen ~= count then
		error("Guard schemas must be a dense array of schemas", 0)
	end
	local copy: { SchemaLike } = table.create(count)
	for index = 1, count do
		local schema = schemas[index]
		if
			type(schema) ~= "table"
			or type(schema.safeParse) ~= "function"
			or type(schema.parse) ~= "function"
		then
			error(`Guard schemas[{index}] is not a RoCha Schema`, 0)
		end
		copy[index] = schema
	end
	return copy
end

local function validateOptions(options: GuardOptions?): GuardOptions
	if options == nil then
		return {}
	end
	if type(options) ~= "table" then
		error("Guard options must be a table or nil", 0)
	end
	if options.permission ~= nil and type(options.permission) ~= "function" then
		error("Guard permission must be a function or nil", 0)
	end
	if options.onViolation ~= nil and type(options.onViolation) ~= "function" then
		error("Guard onViolation must be a function or nil", 0)
	end
	if options.onError ~= nil and type(options.onError) ~= "function" then
		error("Guard onError must be a function or nil", 0)
	end
	if options.clock ~= nil and type(options.clock) ~= "function" then
		error("Guard clock must be a function or nil", 0)
	end
	if options.name ~= nil and (type(options.name) ~= "string" or options.name == "") then
		error("Guard name must be a non-empty string or nil", 0)
	end
	return options
end

local function defaultErrorHandler(report: ErrorReport)
	local text = `[RoCha.Guard] {report.remote}: {report.phase} failed: {report.message}`
	if type(warn) == "function" then
		warn(text)
	else
		print(text)
	end
end

local function remoteLabel(remote: any, name: string?): string
	if name ~= nil then
		return name
	end
	local ok, remoteName = pcall(function()
		return remote.Name
	end)
	if ok and type(remoteName) == "string" and remoteName ~= "" then
		return remoteName
	end
	return "<remote>"
end

local function makeWrapper(options: GuardOptions, handler: Handler)
	local schemas = validateSchemas(options.schemas)
	local permission = options.permission
	local rateLimit = validateRateLimit(options.rateLimit)
	local onViolation = options.onViolation
	local onError = options.onError or defaultErrorHandler
	local clock = options.clock or os.clock
	local schemaCount = #schemas
	local buckets: { [any]: Bucket } = setmetatable({}, { __mode = "k" }) :: any

	local function emitError(remoteName: string, player: any, phase: ErrorPhase, raw: any)
		local message = if type(raw) == "string" then raw else tostring(raw)
		local report: ErrorReport = {
			remote = remoteName,
			player = player,
			phase = phase,
			message = message,
			raw = raw,
		}
		local ok, callbackError = pcall(onError, report)
		if not ok then
			defaultErrorHandler({
				remote = remoteName,
				player = player,
				phase = "onError",
				message = `onError callback threw: {tostring(callbackError)}`,
				raw = callbackError,
			})
		end
	end

	local function emitViolation(remoteName: string, violation: Violation)
		if onViolation == nil then
			return
		end
		local ok, callbackError = pcall(onViolation, violation)
		if not ok then
			emitError(remoteName, violation.player, "onViolation", callbackError)
		end
	end

	local function consumeToken(player: any, now: number): boolean
		local config = rateLimit
		if config == nil then
			return true
		end
		local bucket = buckets[player]
		if bucket == nil then
			bucket = { tokens = config.maxCalls, lastRefill = now }
			buckets[player] = bucket
		end
		local elapsed = now - bucket.lastRefill
		if elapsed > 0 then
			local refill = elapsed * (config.maxCalls / config.windowSeconds)
			bucket.tokens = math.min(config.maxCalls, bucket.tokens + refill)
			bucket.lastRefill = now
		end
		if bucket.tokens >= 1 then
			bucket.tokens -= 1
			return true
		end
		return false
	end

	local function resetPlayer(player: any)
		if player == nil then
			error("Guard resetPlayer player cannot be nil", 0)
		end
		buckets[player] = nil
	end

	-- Assigned by bindEvent/bindFunction before the wrapper can ever run.
	local remoteLabelForWrapper = "<remote>"

	local function setRemoteLabel(label: string)
		remoteLabelForWrapper = label
	end

	local function wrapped(player: any, ...: any): ...any
		local remoteName = remoteLabelForWrapper
		local okClock, now = pcall(clock)
		if not okClock or not isFiniteNumber(now) then
			local reason = if okClock then "clock returned a non-finite value" else tostring(now)
			emitError(remoteName, player, "clock", reason)
			return nil
		end

		if player == nil then
			emitViolation(remoteName, {
				kind = "invalid_caller",
				remote = remoteName,
				player = player,
				message = "Remote invocation is missing a player",
				timestamp = now,
			})
			return nil
		end

		if not consumeToken(player, now) then
			emitViolation(remoteName, {
				kind = "rate_limited",
				remote = remoteName,
				player = player,
				message = "Player exceeded the rate limit for this remote",
				timestamp = now,
			})
			return nil
		end

		local packed = table.pack(...)
		local issues: { ViolationIssue } = {}
		local parsed: { any } = table.create(schemaCount)
		local failed = false

		for index = 1, schemaCount do
			local okParse, result = pcall(schemas[index].safeParse, rawget(packed, index))
			if not okParse then
				emitError(remoteName, player, "schema", result)
				return nil
			end
			if type(result) ~= "table" or type(result.success) ~= "boolean" then
				emitError(
					remoteName,
					player,
					"schema",
					"schema.safeParse returned an invalid result"
				)
				return nil
			end
			if result.success then
				parsed[index] = result.data
			else
				failed = true
				local errorObject = result.error
				if type(errorObject) == "table" and type(errorObject.issues) == "table" then
					for _, issue in errorObject.issues do
						table.insert(issues, {
							argument = index,
							code = tostring(issue.code),
							path = issue.path,
							message = tostring(issue.message),
						})
					end
				else
					table.insert(issues, {
						argument = index,
						code = "invalid_value",
						path = {},
						message = "Argument failed validation",
					})
				end
			end
		end

		if packed.n > schemaCount then
			failed = true
			for index = schemaCount + 1, packed.n do
				table.insert(issues, {
					argument = index,
					code = "unexpected_argument",
					path = {},
					message = `Unexpected argument {index}`,
				})
			end
		end

		if failed then
			emitViolation(remoteName, {
				kind = "invalid_arguments",
				remote = remoteName,
				player = player,
				message = "Remote arguments failed validation",
				timestamp = now,
				issues = issues,
			})
			return nil
		end

		if permission ~= nil then
			local okPermission, allowed = pcall(permission, player, parsed)
			if not okPermission then
				emitError(remoteName, player, "permission", allowed)
				return nil
			end
			if allowed ~= true then
				emitViolation(remoteName, {
					kind = "permission_denied",
					remote = remoteName,
					player = player,
					message = "Permission callback denied the request",
					timestamp = now,
				})
				return nil
			end
		end

		local results = table.pack(pcall(handler, player, table.unpack(parsed, 1, schemaCount)))
		if not results[1] then
			emitError(remoteName, player, "handler", results[2])
			return nil
		end
		return table.unpack(results, 2, results.n)
	end

	return wrapped, resetPlayer, setRemoteLabel
end

local function assertHandler(handler: any): Handler
	if type(handler) ~= "function" then
		error("Guard handler must be a function", 0)
	end
	return handler
end

local function assertRemote(remote: any, apiName: string)
	if remote == nil or (type(remote) ~= "table" and type(remote) ~= "userdata") then
		error(`{apiName}: expected a remote object`, 0)
	end
end

--[=[
	Binds a guard to a `RemoteEvent`'s `OnServerEvent`. The handler is called as
	`handler(player, parsedArgs...)` only after every check passes. Returning
	`nil` from the wrapped callback indicates rejection.

	```lua
	-- ServerScriptService
	local ReplicatedStorage = game:GetService("ReplicatedStorage")
	local RoCha = require(ReplicatedStorage:WaitForChild("RoCha"))

	local purchase = Instance.new("RemoteEvent")
	purchase.Name = "Purchase"
	purchase.Parent = ReplicatedStorage

	local handle = RoCha.Guard.bindEvent(purchase, {
		schemas = {
			RoCha.Schema.string({ min = 1, max = 32 }), -- item id
			RoCha.Schema.number({ min = 1, max = 10, integer = true }), -- quantity
		},
		rateLimit = { maxCalls = 5, windowSeconds = 1 },
		permission = function(player, args)
			return player:GetAttribute("CanPurchase") == true
		end,
		onViolation = function(violation)
			print(violation.kind, violation.player.Name)
		end,
	}, function(player, itemId, quantity)
		print(player.Name, "bought", quantity, itemId)
	end)

	handle.disconnect() -- stop guarding the remote
	```

	@param remote any -- A `RemoteEvent` (or compatible object with `OnServerEvent:Connect`).
	@param options GuardOptions? -- Schemas, permission, rate limit, and reporting options.
	@param handler Handler -- Trusted server callback receiving parsed arguments.
	@return GuardHandle -- Call `disconnect()` to unbind and `resetPlayer(player)` to clear rate-limit state.
]=]
function Guard.bindEvent(remote: any, options: GuardOptions?, handler: Handler): GuardHandle
	assertRemote(remote, "Guard.bindEvent")
	local validatedOptions = validateOptions(options)
	local validatedHandler = assertHandler(handler)
	local signal = remote.OnServerEvent
	if signal == nil or type(signal.Connect) ~= "function" then
		error("Guard.bindEvent: remote does not expose an OnServerEvent signal", 0)
	end
	local label = remoteLabel(remote, validatedOptions.name)
	local wrapped, resetPlayer, setRemoteLabel = makeWrapper(validatedOptions, validatedHandler)
	setRemoteLabel(label)
	local connection = signal:Connect(wrapped)
	local disconnected = false
	local handle: GuardHandle = {
		disconnect = function()
			if disconnected then
				return
			end
			disconnected = true
			connection:Disconnect()
		end,
		resetPlayer = resetPlayer,
	}
	return table.freeze(handle)
end

--[=[
	Binds a guard to a `RemoteFunction`'s `OnServerInvoke`. Client arguments are
	checked before the handler runs; rejections return `nil` without invoking
	the handler. The returned handle's `disconnect()` restores the previous
	`OnServerInvoke` value if it has not been replaced in the meantime.

	```lua
	-- ServerScriptService
	local ReplicatedStorage = game:GetService("ReplicatedStorage")
	local RoCha = require(ReplicatedStorage:WaitForChild("RoCha"))

	local getProfile = Instance.new("RemoteFunction")
	getProfile.Name = "GetProfile"
	getProfile.Parent = ReplicatedStorage

	local handle = RoCha.Guard.bindFunction(getProfile, {
		schemas = {
			RoCha.Schema.number({ min = 1, max = 100, integer = true }), -- page
		},
		rateLimit = { maxCalls = 10, windowSeconds = 1 },
		onViolation = function(violation)
			warn(`Rejected {violation.kind} from {violation.player.Name}`)
		end,
	}, function(player, page)
		return { name = player.Name, page = page }
	end)

	-- A client calling getProfile:InvokeServer(1) receives the table;
	-- rejected calls return nil without running the handler.
	handle.disconnect()
	```

	@param remote any -- A `RemoteFunction` (or compatible object with `OnServerInvoke`).
	@param options GuardOptions? -- Schemas, permission, rate limit, and reporting options.
	@param handler Handler -- Trusted server callback receiving parsed arguments.
	@return GuardHandle -- Call `disconnect()` to restore the previous callback and `resetPlayer(player)` to clear rate-limit state.
]=]
function Guard.bindFunction(remote: any, options: GuardOptions?, handler: Handler): GuardHandle
	assertRemote(remote, "Guard.bindFunction")
	local validatedOptions = validateOptions(options)
	local validatedHandler = assertHandler(handler)
	local label = remoteLabel(remote, validatedOptions.name)
	local wrapped, resetPlayer, setRemoteLabel = makeWrapper(validatedOptions, validatedHandler)
	setRemoteLabel(label)
	local previous = remote.OnServerInvoke
	remote.OnServerInvoke = wrapped
	local disconnected = false
	local handle: GuardHandle = {
		disconnect = function()
			if disconnected then
				return
			end
			disconnected = true
			if remote.OnServerInvoke == wrapped then
				remote.OnServerInvoke = previous
			end
		end,
		resetPlayer = resetPlayer,
	}
	return table.freeze(handle)
end

--[=[
	Binds a guard and detects whether the remote is a `RemoteFunction` or a
	`RemoteEvent`. Detection uses `ClassName == "RemoteFunction"` or an
	existing `OnServerInvoke` callback; otherwise the remote is treated as an
	event.

	```lua
	-- Bind whichever kind of remote is given.
	local ReplicatedStorage = game:GetService("ReplicatedStorage")
	local RoCha = require(ReplicatedStorage:WaitForChild("RoCha"))

	local remote = Instance.new("RemoteEvent")
	remote.Name = "Ping"
	remote.Parent = ReplicatedStorage

	local handle = RoCha.Guard.bind(remote, {
		schemas = {}, -- no client arguments are accepted
		rateLimit = { maxCalls = 10, windowSeconds = 1 },
	}, function(player)
		print(player.Name, "pinged")
	end)

	handle.disconnect()
	```

	@param remote any -- A `RemoteEvent` or `RemoteFunction`.
	@param options GuardOptions? -- Schemas, permission, rate limit, and reporting options.
	@param handler Handler -- Trusted server callback receiving parsed arguments.
	@return GuardHandle -- Handle returned by `bindEvent` or `bindFunction`.
]=]
function Guard.bind(remote: any, options: GuardOptions?, handler: Handler): GuardHandle
	assertRemote(remote, "Guard.bind")
	local className: any = nil
	pcall(function()
		className = remote.ClassName
	end)
	if className == "RemoteFunction" then
		return Guard.bindFunction(remote, options, handler)
	end
	local hasEvent = remote.OnServerEvent ~= nil
	local hasInvoke = remote.OnServerInvoke ~= nil
	if not hasEvent and hasInvoke then
		return Guard.bindFunction(remote, options, handler)
	end
	return Guard.bindEvent(remote, options, handler)
end

return Guard
