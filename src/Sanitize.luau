--!strict

--[=[
	@class Sanitize
	Value normalization helpers for untrusted input.

	Sanitize prepares values for further validation or storage. It does **not**
	moderate content and is not a replacement for Roblox's text filtering
	(`TextService:FilterStringAsync`) for player-visible text.
]=]
local Sanitize = {}

export type TextOptions = {
	maxLength: number?, -- Maximum code points to keep after normalization. Defaults to 256.
	trim: boolean?, -- Trim leading and trailing ASCII whitespace first. Defaults to true.
	removeControls: boolean?, -- Remove Unicode Cc control characters. Defaults to true.
}

local DEFAULT_TEXT_MAX_LENGTH = 256

local function isContinuation(byte: number): boolean
	return byte >= 0x80 and byte <= 0xBF
end

-- Decodes one UTF-8 scalar starting at `index`. Returns `(codepoint, length)` for
-- a valid sequence, or `(nil, 1)` for an invalid byte. Overlong encodings,
-- surrogate halves, and values above U+10FFFF are treated as invalid.
local function decodeUtf8(input: string, index: number): (number?, number)
	local first = string.byte(input, index)
	if first == nil then
		return nil, 1
	end
	if first <= 0x7F then
		return first, 1
	end
	if first >= 0xC2 and first <= 0xDF then
		local second = string.byte(input, index + 1)
		if second ~= nil and isContinuation(second) then
			return (first - 0xC0) * 0x40 + (second - 0x80), 2
		end
		return nil, 1
	end
	if first >= 0xE0 and first <= 0xEF then
		local second = string.byte(input, index + 1)
		local third = string.byte(input, index + 2)
		if second ~= nil and third ~= nil and isContinuation(second) and isContinuation(third) then
			local codepoint = (first - 0xE0) * 0x1000 + (second - 0x80) * 0x40 + (third - 0x80)
			if codepoint >= 0x800 and (codepoint < 0xD800 or codepoint > 0xDFFF) then
				return codepoint, 3
			end
		end
		return nil, 1
	end
	if first >= 0xF0 and first <= 0xF4 then
		local second = string.byte(input, index + 1)
		local third = string.byte(input, index + 2)
		local fourth = string.byte(input, index + 3)
		if
			second ~= nil
			and third ~= nil
			and fourth ~= nil
			and isContinuation(second)
			and isContinuation(third)
			and isContinuation(fourth)
		then
			local codepoint = (first - 0xF0) * 0x40000
				+ (second - 0x80) * 0x1000
				+ (third - 0x80) * 0x40
				+ (fourth - 0x80)
			if codepoint >= 0x10000 and codepoint <= 0x10FFFF then
				return codepoint, 4
			end
		end
		return nil, 1
	end
	return nil, 1
end

local function isControl(codepoint: number): boolean
	return codepoint <= 0x1F or (codepoint >= 0x7F and codepoint <= 0x9F)
end

local function assertString(value: any, name: string): string
	if type(value) ~= "string" then
		error(`{name} must be a string, received {typeof(value)}`, 0)
	end
	return value
end

local function assertLengthOption(value: any, name: string): number
	if type(value) ~= "number" or value ~= value or value < 0 or value % 1 ~= 0 then
		error(`{name} must be a non-negative integer`, 0)
	end
	return value
end

--[=[
	Trims leading and trailing ASCII whitespace (space, tab, newline, carriage
	return, form feed, and vertical tab).

	```lua
	local message = Sanitize.trim("  hello world\n")
	print(message) -- "hello world"
	```

	@param input string -- Text to trim.
	@return string -- Trimmed text.
]=]
function Sanitize.trim(input: string): string
	assertString(input, "Sanitize.trim input")
	local startIndex = 1
	local endIndex = #input
	while startIndex <= endIndex do
		local byte = string.byte(input, startIndex)
		if byte ~= 9 and byte ~= 10 and byte ~= 11 and byte ~= 12 and byte ~= 13 and byte ~= 32 then
			break
		end
		startIndex += 1
	end
	while endIndex >= startIndex do
		local byte = string.byte(input, endIndex)
		if byte ~= 9 and byte ~= 10 and byte ~= 11 and byte ~= 12 and byte ~= 13 and byte ~= 32 then
			break
		end
		endIndex -= 1
	end
	return string.sub(input, startIndex, endIndex)
end

--[=[
	Removes Unicode general-category Cc control characters: U+0000–U+001F and
	U+007F–U+009F. This includes C1 controls such as NEL (U+0085), which takes
	two bytes in UTF-8. Invalid UTF-8 bytes are also removed, so the result is
	always valid UTF-8. Printable characters are preserved byte-for-byte.

	```lua
	local cleaned = Sanitize.removeControlCharacters("hi\0there\127")
	print(cleaned) -- "hithere"
	print(Sanitize.removeControlCharacters("ok\255bad")) -- "okbad"
	```

	@param input string -- Text to normalize.
	@return string -- Valid UTF-8 text without control characters.
]=]
function Sanitize.removeControlCharacters(input: string): string
	assertString(input, "Sanitize.removeControlCharacters input")
	local parts: { string } = {}
	local index = 1
	local length = #input
	local chunkStart = 1
	while index <= length do
		local codepoint, size = decodeUtf8(input, index)
		if codepoint == nil or isControl(codepoint) then
			if index > chunkStart then
				table.insert(parts, string.sub(input, chunkStart, index - 1))
			end
			index += size
			chunkStart = index
		else
			index += size
		end
	end
	if chunkStart <= length then
		table.insert(parts, string.sub(input, chunkStart))
	end
	return table.concat(parts)
end

--[=[
	Limits a valid UTF-8 string to at most `maxLength` Unicode code points.
	The string is truncated at a code-point boundary, never in the middle of a
	multi-byte character.

	```lua
	print(Sanitize.limitLength("héllo", 2)) -- "hé"
	print(Sanitize.limitLength("hello", 10)) -- "hello"
	print(Sanitize.limitLength("hello", 0)) -- ""
	```

	@param input string -- Valid UTF-8 text.
	@param maxLength number -- Maximum number of code points to keep.
	@return string -- Input prefix of at most `maxLength` code points.
]=]
function Sanitize.limitLength(input: string, maxLength: number): string
	assertString(input, "Sanitize.limitLength input")
	assertLengthOption(maxLength, "Sanitize.limitLength maxLength")
	if maxLength == 0 then
		return ""
	end
	local count = utf8.len(input)
	if count == nil then
		error("Sanitize.limitLength input must be valid UTF-8", 0)
	end
	if count <= maxLength then
		return input
	end
	local endIndex = utf8.offset(input, maxLength + 1)
	return string.sub(input, 1, endIndex - 1)
end

--[=[
	Clamps a number to the inclusive range `[min, max]`. `NaN` is rejected with
	an error. Positive infinity clamps to `max`, and negative infinity clamps
	to `min`.

	```lua
	print(Sanitize.clampNumber(150, 0, 100)) -- 100
	print(Sanitize.clampNumber(-5, 0, 100)) -- 0
	local ok = pcall(Sanitize.clampNumber, 0 / 0, 0, 100)
	print(ok) -- false
	```

	@param value number -- Number to clamp; must not be NaN.
	@param min number -- Finite lower bound.
	@param max number -- Finite upper bound; must be >= `min`.
	@return number -- Value within `[min, max]`.
]=]
function Sanitize.clampNumber(value: number, min: number, max: number): number
	if type(value) ~= "number" or value ~= value then
		error("Sanitize.clampNumber value must be a number and not NaN", 0)
	end
	if type(min) ~= "number" or min ~= min or min == math.huge or min == -math.huge then
		error("Sanitize.clampNumber min must be a finite number", 0)
	end
	if type(max) ~= "number" or max ~= max or max == math.huge or max == -math.huge then
		error("Sanitize.clampNumber max must be a finite number", 0)
	end
	if min > max then
		error("Sanitize.clampNumber min cannot be greater than max", 0)
	end
	if value < min then
		return min
	elseif value > max then
		return max
	end
	return value
end

--[=[
	Normalizes a text string through the default safety pipeline: trim ASCII
	whitespace, remove Unicode Cc control characters (and invalid UTF-8), then
	limit the result to a number of Unicode code points.

	This is normalization only. It does not filter profanity, personal
	information, or inappropriate content; use Roblox's text filtering before
	displaying player-authored text to other players.

	```lua
	local clean = Sanitize.text("  hello\0 world  ", { maxLength = 11 })
	print(clean) -- "hello world"
	local noTrim = Sanitize.text("  spaced  ", { trim = false, removeControls = false })
	print(noTrim) -- "  spaced  "
	```

	@param input string -- Untrusted text.
	@param options TextOptions? -- `maxLength` (default 256), `trim`, `removeControls`.
	@return string -- Normalized text no longer than `maxLength` code points.
]=]
function Sanitize.text(input: string, options: TextOptions?): string
	assertString(input, "Sanitize.text input")
	local maxLength = if options ~= nil and options.maxLength ~= nil
		then assertLengthOption(options.maxLength, "Sanitize.text maxLength")
		else DEFAULT_TEXT_MAX_LENGTH
	local shouldTrim = if options ~= nil and options.trim ~= nil then options.trim else true
	local removeControls = if options ~= nil and options.removeControls ~= nil
		then options.removeControls
		else true
	local result = input
	if shouldTrim then
		result = Sanitize.trim(result)
	end
	if removeControls then
		result = Sanitize.removeControlCharacters(result)
	end
	-- limitLength requires valid UTF-8; removal above guarantees it only when
	-- controls are removed, so strip invalid bytes defensively otherwise.
	if not removeControls and utf8.len(result) == nil then
		result = Sanitize.removeControlCharacters(result)
	end
	return Sanitize.limitLength(result, maxLength)
end

return Sanitize
