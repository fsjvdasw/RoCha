--!strict
--[=[
	Optional, best-effort client-side tripwires.

	Detection provides small decoys that invoke an `onDetect` callback when
	something touches them. It is **advisory only**:

	- Everything on the client is readable and modifiable by exploiters, so
	  every hook here can be bypassed. Exploiters can also trigger reports on
	  purpose to create noise or get legitimate code flagged.
	- Legitimate game code, plugins, or instrumentation can call a watched
	  function or decoy, producing false positives.
	- Detection only calls `onDetect`. It never kicks, bans, or blocks a player
	  by itself. Treat reports as hints to correlate with server-side evidence.

	@class Detection
]=]
local Detection = {}

export type Confidence = "low" | "medium" | "high"

export type Method = "honeypot" | "watchFunction"

export type Report = {
	kind: string,
	method: Method,
	confidence: Confidence,
	message: string,
	details: { [string]: any },
}

export type DetectionOptions = {
	onDetect: (report: Report) -> (), -- Required callback invoked with a frozen report.
	kind: string?, -- Report kind. Defaults to `"honeypot_call"` or `"function_called"`.
	confidence: Confidence?, -- `"low"`, `"medium"`, or `"high"`. Defaults to `"medium"` for honeypots and `"low"` for watched functions.
	once: boolean?, -- Report only the first call when true (default true).
	label: string?, -- Name included in the report and message. Defaults to `"honeypot"` or the watched key.
}

export type WatchHandle = {
	disconnect: () -> (), -- Restores the original function if it is still the wrapper. Idempotent.
}

type ResolvedOptions = {
	onDetect: (report: Report) -> (),
	kind: string,
	confidence: Confidence,
	once: boolean,
	label: string,
}

local CONFIDENCE_LEVELS: { [string]: boolean } = table.freeze({
	low = true,
	medium = true,
	high = true,
})

local function isNonEmptyString(value: any): boolean
	return type(value) == "string" and value ~= ""
end

local function resolveOptions(
	options: any,
	method: Method,
	defaultKind: string,
	defaultConfidence: Confidence,
	defaultLabel: string
): ResolvedOptions
	local apiName = `Detection.{method}`
	if type(options) ~= "table" then
		error(`{apiName} options must be a table`, 0)
	end
	if type(options.onDetect) ~= "function" then
		error(`{apiName} requires an onDetect function`, 0)
	end
	local kind = if options.kind ~= nil then options.kind else defaultKind
	if not isNonEmptyString(kind) then
		error(`{apiName} kind must be a non-empty string`, 0)
	end
	local confidence = if options.confidence ~= nil then options.confidence else defaultConfidence
	if type(confidence) ~= "string" or not CONFIDENCE_LEVELS[confidence] then
		error(`{apiName} confidence must be "low", "medium", or "high"`, 0)
	end
	local once = if options.once ~= nil then options.once else true
	if type(once) ~= "boolean" then
		error(`{apiName} once must be a boolean`, 0)
	end
	local label = if options.label ~= nil then options.label else defaultLabel
	if not isNonEmptyString(label) then
		error(`{apiName} label must be a non-empty string`, 0)
	end
	return {
		onDetect = options.onDetect,
		kind = kind,
		confidence = confidence,
		once = once,
		label = label,
	}
end

local function makeReporter(
	resolved: ResolvedOptions,
	method: Method
): (details: { [string]: any }) -> ()
	local reported = false
	local message = if method == "honeypot"
		then `Honeypot "{resolved.label}" was called`
		else `Watched function "{resolved.label}" was called`
	return function(details: { [string]: any })
		if resolved.once and reported then
			return
		end
		reported = true
		local report: Report = table.freeze({
			kind = resolved.kind,
			method = method,
			confidence = resolved.confidence,
			message = message,
			details = table.freeze(details),
		})
		-- A throwing callback must not break the trap, the wrapped function, or
		-- the code that called it.
		pcall(resolved.onDetect, report)
	end
end

--[=[
	Creates a decoy function that reports when called. The returned function
	accepts any arguments, always returns `nil`, and calls `onDetect` at most
	once unless `once = false`. Callback errors are swallowed.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Detection = RoCha.Detection

	local decoy = Detection.honeypot({
		label = "debugBackdoor",
		confidence = "medium",
		onDetect = function(report)
			-- Send report.kind, report.method, and report.confidence to the server.
			print(report.kind, report.method, report.confidence)
		end,
	})

	decoy("anything") -- reports "honeypot_call" once and returns nil
	```

	@param options DetectionOptions -- Required `onDetect` callback plus optional `kind`, `confidence`, `once`, and `label`.
	@return (...any) -> nil -- Trap function. Calling it reports and returns `nil`.
]=]
function Detection.honeypot(options: DetectionOptions): (...any) -> nil
	local resolved = resolveOptions(options, "honeypot", "honeypot_call", "medium", "honeypot")
	local report = makeReporter(resolved, "honeypot")
	return function(...: any): nil
		report({
			label = resolved.label,
			argumentCount = select("#", ...),
		})
		return nil
	end
end

--[=[
	Replaces `owner[key]` with a wrapper that reports when called, then forwards
	all arguments to the original function and returns all of its results. The
	original function does not receive `owner` as an implicit `self`; call the
	wrapper as `owner[key](...)`.

	`owner[key]` must already hold a function, and assigning the wrapper must
	succeed. The original is restored by `disconnect()` only if `owner[key]` is
	still this wrapper at that moment. Callback errors are swallowed so the
	original function still runs.

	```lua
	local RoCha = require(game:GetService("ReplicatedStorage"):WaitForChild("RoCha"))
	local Detection = RoCha.Detection

	local api = {
		reward = function(player, amount)
			return true, amount
		end,
	}

	local handle = Detection.watchFunction(api, "reward", {
		label = "api.reward",
		confidence = "low",
		onDetect = function(report)
			-- report.kind == "function_called", report.method == "watchFunction"
			print(report.confidence, report.details.key, report.details.argumentCount)
		end,
	})

	local ok, amount = api.reward(player, 10) -- reports once, returns true, 10
	handle.disconnect() -- restores the original api.reward
	```

	@param owner any -- Table or object whose field should be wrapped.
	@param key string -- Non-empty field name on `owner` that currently holds a function.
	@param options DetectionOptions -- Required `onDetect` callback plus optional `kind`, `confidence`, `once`, and `label`.
	@return WatchHandle -- Frozen handle with an idempotent `disconnect()` method.
]=]
function Detection.watchFunction(owner: any, key: string, options: DetectionOptions): WatchHandle
	local ownerType = type(owner)
	if ownerType ~= "table" and ownerType ~= "userdata" then
		error("Detection.watchFunction owner must be a table or object", 0)
	end
	if type(key) ~= "string" or key == "" then
		error("Detection.watchFunction key must be a non-empty string", 0)
	end
	local resolved = resolveOptions(options, "watchFunction", "function_called", "low", key)
	local okOriginal, original = pcall(function()
		return owner[key]
	end)
	if not okOriginal then
		error(`Detection.watchFunction could not read owner["{key}"]: {tostring(original)}`, 0)
	end
	if type(original) ~= "function" then
		error(`Detection.watchFunction target owner["{key}"] must be a function`, 0)
	end

	local report = makeReporter(resolved, "watchFunction")
	local function wrapper(...: any): ...any
		report({
			label = resolved.label,
			key = key,
			argumentCount = select("#", ...),
		})
		return original(...)
	end

	local okAssign, assignError = pcall(function()
		owner[key] = wrapper
	end)
	if not okAssign then
		error(
			`Detection.watchFunction could not replace owner["{key}"]: {tostring(assignError)}`,
			0
		)
	end

	local disconnected = false
	local handle: WatchHandle = {
		disconnect = function()
			if disconnected then
				return
			end
			disconnected = true
			local okRead, current = pcall(function()
				return owner[key]
			end)
			if okRead and rawequal(current, wrapper) then
				pcall(function()
					owner[key] = original
				end)
			end
		end,
	}
	return table.freeze(handle)
end

table.freeze(Detection)
return Detection
