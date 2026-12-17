--!strict
-- Zod-style schema validation for Roblox values.

--[=[
	@class Schema
	Zod-style schema validation for Roblox values.

	Every validator returns a frozen schema object with `parse(value, options?)`
	(throwing a `ValidationError` with structured `issues`) and
	`safeParse(value, options?)` (returning `{ success = true, data = ... }` or
	`{ success = false, error = ... }`). Object schemas reject unknown keys by
	default, numbers must be finite, and oversized strings and tables are
	rejected with clear error paths.
]=]
local Schema = {}

export type Path = { string | number }

export type Issue = {
	code: string,
	path: Path,
	message: string,
	unionErrors: { { Issue } }?,
}

export type ValidationError = {
	name: "ValidationError",
	message: string,
	issues: { Issue },
}

export type SafeParseSuccess<T> = {
	success: true,
	data: T,
}

export type SafeParseFailure = {
	success: false,
	error: ValidationError,
}

export type SafeParseResult<T> = SafeParseSuccess<T> | SafeParseFailure

export type ParseOptions = {
	maxStringLength: number?,
	maxTableEntries: number?,
	maxDepth: number?,
}

export type Schema<T> = {
	kind: string,
	parse: (value: any, options: ParseOptions?) -> T,
	safeParse: (value: any, options: ParseOptions?) -> SafeParseResult<T>,
	optional: () -> Schema<T?>,
}

export type StringOptions = {
	min: number?,
	max: number?,
	length: number?,
}

export type NumberOptions = {
	min: number?,
	max: number?,
	integer: boolean?,
}

export type ArrayOptions = {
	min: number?,
	max: number?,
}

export type MapOptions = {
	min: number?,
	max: number?,
}

export type ObjectOptions = {
	unknownKeys: ("reject" | "strip")?,
}

export type InstanceOptions = {
	exact: boolean?,
}

export type Shape = { [string]: Schema<any> }

type ResolvedOptions = {
	maxStringLength: number,
	maxTableEntries: number,
	maxDepth: number,
}

type ParseContext = {
	issues: { Issue },
	options: ResolvedOptions,
}

type ParseFn = (value: any, ctx: ParseContext, path: Path, depth: number) -> (boolean, any)

local LIMITS = table.freeze({
	maxStringLength = 65536,
	maxTableEntries = 4096,
	maxDepth = 32,
})

--[=[
	Default parser limits. All three can be overridden per call through
	`parse(value, options)` or `safeParse(value, options)`.
	@prop limits { maxStringLength: number, maxTableEntries: number, maxDepth: number }
	@within Schema
	@readonly
]=]
Schema.limits = LIMITS

local parseFns = setmetatable({}, { __mode = "k" }) :: { [any]: ParseFn }

local optional: (Schema<any>) -> Schema<any>

local function joinPath(path: Path, key: string | number): Path
	local nextPath = table.clone(path)
	table.insert(nextPath, key)
	return nextPath
end

local function formatPath(path: Path): string
	if #path == 0 then
		return "<root>"
	end
	local result = ""
	for _, segment in path do
		if type(segment) == "number" then
			result ..= `[{segment}]`
		elseif string.match(segment, "^[%a_][%w_]*$") ~= nil then
			result ..= if result == "" then segment else `.{segment}`
		else
			result ..= `[{string.format("%q", segment)}]`
		end
	end
	return result
end

local function valueTypeName(value: any): string
	local valueType = typeof(value)
	if valueType == "nil" then
		return "nil"
	end
	return valueType
end

local function addIssue(
	ctx: ParseContext,
	code: string,
	path: Path,
	message: string,
	unionErrors: { { Issue } }?
)
	table.insert(ctx.issues, {
		code = code,
		path = path,
		message = message,
		unionErrors = unionErrors,
	})
end

local function makeError(issues: { Issue }): ValidationError
	local parts: { string } = {}
	for _, issue in issues do
		table.insert(parts, `${formatPath(issue.path)}: {issue.message}`)
	end
	local err: any = {
		name = "ValidationError",
		message = `Validation failed: {table.concat(parts, "; ")}`,
		issues = issues,
	}
	setmetatable(err, {
		__tostring = function(self: any): string
			return self.message
		end,
	})
	return err :: ValidationError
end

local function resolveOptions(options: ParseOptions?): ResolvedOptions
	if options == nil then
		return {
			maxStringLength = LIMITS.maxStringLength,
			maxTableEntries = LIMITS.maxTableEntries,
			maxDepth = LIMITS.maxDepth,
		}
	end
	local resolved: ResolvedOptions = {
		maxStringLength = options.maxStringLength or LIMITS.maxStringLength,
		maxTableEntries = options.maxTableEntries or LIMITS.maxTableEntries,
		maxDepth = options.maxDepth or LIMITS.maxDepth,
	}
	for _, field in { "maxStringLength", "maxTableEntries", "maxDepth" } do
		local value = (resolved :: any)[field]
		if type(value) ~= "number" or value ~= value or value < 0 or value % 1 ~= 0 then
			error(`Invalid parse option {field}: expected a non-negative integer`, 0)
		end
	end
	return resolved
end

local function getParse(schema: Schema<any>): ParseFn
	local fn = parseFns[schema]
	if fn == nil then
		error("Expected a RoCha Schema", 0)
	end
	return fn
end

local function isSchema(value: any): boolean
	return typeof(value) == "table" and parseFns[value] ~= nil
end

local function makeSchema<T>(kind: string, fn: ParseFn): Schema<T>
	local schema: any
	schema = {
		kind = kind,
		parse = function(value: any, options: ParseOptions?): T
			local ctx: ParseContext = { issues = {}, options = resolveOptions(options) }
			local ok, result = fn(value, ctx, {}, 0)
			if not ok or #ctx.issues > 0 then
				error(makeError(ctx.issues), 0)
			end
			return result :: T
		end,
		safeParse = function(value: any, options: ParseOptions?): SafeParseResult<T>
			local ctx: ParseContext = { issues = {}, options = resolveOptions(options) }
			local ok, result = fn(value, ctx, {}, 0)
			if ok and #ctx.issues == 0 then
				return { success = true, data = result :: T }
			end
			return { success = false, error = makeError(ctx.issues) }
		end,
		optional = function(): Schema<T?>
			return optional(schema) :: Schema<T?>
		end,
	}
	parseFns[schema] = fn
	table.freeze(schema)
	return schema :: Schema<T>
end

local function isFiniteNumber(value: any): boolean
	return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

local function validateCountOption(name: string, value: any)
	if value ~= nil then
		if type(value) ~= "number" or value ~= value or value < 0 or value % 1 ~= 0 then
			error(`Invalid {name} option: expected a non-negative integer`, 0)
		end
	end
end

local function validateRangeOptions(options: { min: number?, max: number? }?)
	if options == nil then
		return
	end
	validateCountOption("min", options.min)
	validateCountOption("max", options.max)
	if options.min ~= nil and options.max ~= nil and options.min > options.max then
		error("Invalid options: min cannot be greater than max", 0)
	end
end

--[=[
	Accepts a string, optionally bounded by length.

	```lua
	local name = Schema.string({ min = 1, max = 32 })
	local result = name.safeParse("Ada")
	-- result.success == true, result.data == "Ada"
	local bad = name.safeParse("")
	-- bad.success == false, bad.error.issues[1].code == "too_small"
	```

	@param options StringOptions? -- `min`, `max`, and `length` bounds.
	@return Schema<string>
]=]
function Schema.string(options: StringOptions?): Schema<string>
	validateRangeOptions(options)
	if options ~= nil then
		validateCountOption("length", options.length)
	end
	local min = options and options.min or nil
	local max = options and options.max or nil
	local exact = options and options.length or nil
	return makeSchema("string", function(value, ctx, path, _depth)
		if typeof(value) ~= "string" then
			addIssue(ctx, "invalid_type", path, `Expected string, received {valueTypeName(value)}`)
			return false, nil
		end
		local length = #value
		if length > ctx.options.maxStringLength then
			addIssue(
				ctx,
				"too_big",
				path,
				`String length {length} exceeds maximum of {ctx.options.maxStringLength}`
			)
			return false, nil
		end
		if exact ~= nil and length ~= exact then
			addIssue(ctx, "invalid_length", path, `String must be exactly {exact} characters long`)
			return false, nil
		end
		if min ~= nil and length < min then
			addIssue(ctx, "too_small", path, `String must contain at least {min} characters`)
			return false, nil
		end
		if max ~= nil and length > max then
			addIssue(ctx, "too_big", path, `String must contain at most {max} characters`)
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts a finite number. NaN and both infinities are always rejected.

	```lua
	local age = Schema.number({ min = 0, max = 150, integer = true })
	age.parse(36) -- 36
	local result = age.safeParse(1.5)
	-- result.success == false, result.error.issues[1].code == "invalid_type"
	print(age.safeParse(0 / 0).success) -- false
	```

	@param options NumberOptions? -- `min`, `max`, and `integer`.
	@return Schema<number>
]=]
function Schema.number(options: NumberOptions?): Schema<number>
	if options ~= nil then
		if options.min ~= nil and not isFiniteNumber(options.min) then
			error("Invalid min option: expected a finite number", 0)
		end
		if options.max ~= nil and not isFiniteNumber(options.max) then
			error("Invalid max option: expected a finite number", 0)
		end
		if options.min ~= nil and options.max ~= nil and options.min > options.max then
			error("Invalid options: min cannot be greater than max", 0)
		end
	end
	local min = options and options.min or nil
	local max = options and options.max or nil
	local integer = options ~= nil and options.integer == true
	return makeSchema("number", function(value, ctx, path, _depth)
		if typeof(value) ~= "number" then
			addIssue(ctx, "invalid_type", path, `Expected number, received {valueTypeName(value)}`)
			return false, nil
		end
		if value ~= value then
			addIssue(ctx, "not_finite", path, "Expected a finite number, received NaN")
			return false, nil
		end
		if value == math.huge or value == -math.huge then
			addIssue(ctx, "not_finite", path, "Expected a finite number, received infinity")
			return false, nil
		end
		if integer and value % 1 ~= 0 then
			addIssue(ctx, "invalid_type", path, "Expected an integer")
			return false, nil
		end
		if min ~= nil and value < min then
			addIssue(ctx, "too_small", path, `Number must be at least {min}`)
			return false, nil
		end
		if max ~= nil and value > max then
			addIssue(ctx, "too_big", path, `Number must be at most {max}`)
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts a boolean.

	```lua
	local flag = Schema.boolean()
	flag.parse(true) -- true
	print(flag.safeParse("true").success) -- false
	```

	@return Schema<boolean>
]=]
function Schema.boolean(): Schema<boolean>
	return makeSchema("boolean", function(value, ctx, path, _depth)
		if typeof(value) ~= "boolean" then
			addIssue(ctx, "invalid_type", path, `Expected boolean, received {valueTypeName(value)}`)
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts one exact primitive value.

	```lua
	local version = Schema.literal(1)
	version.parse(1) -- 1
	print(version.safeParse(2).success) -- false
	```

	@param expected string | number | boolean -- The only accepted value. Must be finite.
	@return Schema<any>
]=]
function Schema.literal(expected: any): Schema<any>
	local expectedType = typeof(expected)
	if expectedType ~= "string" and expectedType ~= "boolean" then
		if expectedType ~= "number" or not isFiniteNumber(expected) then
			error("Invalid literal: expected a string, boolean, or finite number", 0)
		end
	end
	local display = if expectedType == "string"
		then string.format("%q", expected)
		else tostring(expected)
	return makeSchema("literal", function(value, ctx, path, _depth)
		if value ~= expected then
			addIssue(ctx, "invalid_literal", path, `Expected literal {display}`)
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts one of a non-empty list of primitive values.

	```lua
	local role = Schema.enum({ "admin", "moderator", "player" })
	role.parse("player") -- "player"
	print(role.safeParse("owner").success) -- false
	```

	@param values { any } -- Allowed string, boolean, or finite number values.
	@return Schema<any>
]=]
function Schema.enum(values: { any }): Schema<any>
	if typeof(values) ~= "table" or #values == 0 then
		error("Invalid enum: expected a non-empty array of primitive values", 0)
	end
	local allowed: { any } = {}
	local displays: { string } = {}
	for _, value in values do
		local valueType = typeof(value)
		if valueType ~= "string" and valueType ~= "boolean" then
			if valueType ~= "number" or not isFiniteNumber(value) then
				error("Invalid enum value: expected a string, boolean, or finite number", 0)
			end
		end
		table.insert(allowed, value)
		table.insert(
			displays,
			if valueType == "string" then string.format("%q", value) else tostring(value)
		)
	end
	local joined = table.concat(displays, ", ")
	return makeSchema("enum", function(value, ctx, path, _depth)
		local valueType = typeof(value)
		if valueType == "string" or valueType == "boolean" or type(value) == "number" then
			if type(value) == "number" and value ~= value then
				addIssue(ctx, "invalid_enum_value", path, `Expected one of: {joined}`)
				return false, nil
			end
			for _, option in allowed do
				if value == option then
					return true, value
				end
			end
		end
		addIssue(ctx, "invalid_enum_value", path, `Expected one of: {joined}`)
		return false, nil
	end)
end

--[=[
	Accepts a dense array whose elements match `item`.

	```lua
	local scores = Schema.array(Schema.number({ min = 0 }), { min = 1, max = 10 })
	scores.parse({ 3, 5, 8 }) -- { 3, 5, 8 }
	local result = scores.safeParse({ 3, "five" })
	-- result.success == false, result.error.issues[1].path == { 2 }
	```

	@param item Schema<T> -- Schema for each element.
	@param options ArrayOptions? -- `min` and `max` element counts.
	@return Schema<{ T }>
]=]
function Schema.array<T>(item: Schema<T>, options: ArrayOptions?): Schema<{ T }>
	if not isSchema(item) then
		error("Invalid array schema: expected a RoCha Schema", 0)
	end
	validateRangeOptions(options)
	local min = options and options.min or nil
	local max = options and options.max or nil
	return makeSchema("array", function(value, ctx, path, depth)
		if typeof(value) ~= "table" then
			addIssue(ctx, "invalid_type", path, `Expected array, received {valueTypeName(value)}`)
			return false, nil
		end
		if depth >= ctx.options.maxDepth then
			addIssue(
				ctx,
				"max_depth",
				path,
				`Maximum nesting depth of {ctx.options.maxDepth} exceeded`
			)
			return false, nil
		end
		local count = 0
		local maxIndex = 0
		local key: any = nil
		while true do
			key = next(value, key)
			if key == nil then
				break
			end
			if type(key) ~= "number" or key < 1 or key % 1 ~= 0 then
				addIssue(
					ctx,
					"invalid_type",
					path,
					`Expected a dense array with integer keys; found key of type {valueTypeName(key)}`
				)
				return false, nil
			end
			count += 1
			if count > ctx.options.maxTableEntries then
				addIssue(
					ctx,
					"too_big",
					path,
					`Array length exceeds maximum of {ctx.options.maxTableEntries} entries`
				)
				return false, nil
			end
			if key > maxIndex then
				maxIndex = key
			end
		end
		if maxIndex ~= count then
			addIssue(ctx, "invalid_type", path, "Expected a dense array without holes")
			return false, nil
		end
		if min ~= nil and count < min then
			addIssue(ctx, "too_small", path, `Array must contain at least {min} elements`)
		end
		if max ~= nil and count > max then
			addIssue(ctx, "too_big", path, `Array must contain at most {max} elements`)
		end
		local out: { T } = table.create(count)
		local itemParse = getParse(item)
		for index = 1, count do
			local parsedOk, parsed =
				itemParse(rawget(value, index), ctx, joinPath(path, index), depth + 1)
			if parsedOk then
				out[index] = parsed
			end
		end
		return #ctx.issues == 0, out
	end)
end

--[=[
	Accepts a table with string keys matching `shape`. Unknown keys fail by
	default; use `object(shape, { unknownKeys = "strip" })` to drop them instead.

	```lua
	local user = Schema.object({
		name = Schema.string({ min = 1, max = 32 }),
		age = Schema.optional(Schema.number({ min = 0, integer = true })),
	})
	local result = user.safeParse({ name = "Ada", age = 36 })
	-- result.success == true
	local strict = user.safeParse({ name = "Ada", extra = true })
	-- strict.success == false, strict.error.issues[1].code == "unrecognized_key"

	local lenient = Schema.object({ name = Schema.string() }, { unknownKeys = "strip" })
	lenient.parse({ name = "Ada", extra = true }) -- { name = "Ada" }
	```

	@param shape Shape -- Map of key names to schemas.
	@param options ObjectOptions? -- `unknownKeys` is `"reject"` (default) or `"strip"`.
	@return Schema<{ [string]: any }>
]=]
function Schema.object(shape: Shape, options: ObjectOptions?): Schema<{ [string]: any }>
	if typeof(shape) ~= "table" then
		error("Invalid object shape: expected a table", 0)
	end
	local shapeCopy: Shape = {}
	for key, fieldSchema in shape do
		if typeof(key) ~= "string" then
			error("Invalid object shape: keys must be strings", 0)
		end
		if not isSchema(fieldSchema) then
			error(`Invalid object shape: field "{key}" is not a RoCha Schema`, 0)
		end
		shapeCopy[key] = fieldSchema
	end
	local unknownKeys = if options ~= nil and options.unknownKeys ~= nil
		then options.unknownKeys
		else "reject"
	if unknownKeys ~= "reject" and unknownKeys ~= "strip" then
		error("Invalid object option: unknownKeys must be 'reject' or 'strip'", 0)
	end
	return makeSchema("object", function(value, ctx, path, depth)
		if typeof(value) ~= "table" then
			addIssue(ctx, "invalid_type", path, `Expected object, received {valueTypeName(value)}`)
			return false, nil
		end
		if depth >= ctx.options.maxDepth then
			addIssue(
				ctx,
				"max_depth",
				path,
				`Maximum nesting depth of {ctx.options.maxDepth} exceeded`
			)
			return false, nil
		end
		local keys: { any } = {}
		local key: any = nil
		while true do
			key = next(value, key)
			if key == nil then
				break
			end
			table.insert(keys, key)
			if #keys > ctx.options.maxTableEntries then
				addIssue(
					ctx,
					"too_big",
					path,
					`Object has more than the maximum of {ctx.options.maxTableEntries} entries`
				)
				return false, nil
			end
		end
		local out: { [string]: any } = {}
		for _, inputKey in keys do
			if typeof(inputKey) ~= "string" then
				addIssue(
					ctx,
					"invalid_type",
					path,
					`Expected string keys in object; found key of type {valueTypeName(inputKey)}`
				)
			elseif shapeCopy[inputKey] == nil then
				if unknownKeys == "reject" then
					addIssue(
						ctx,
						"unrecognized_key",
						joinPath(path, inputKey),
						`Unrecognized key "{inputKey}"`
					)
				end
			end
		end
		for fieldName, fieldSchema in shapeCopy do
			local parsedOk, parsed = getParse(fieldSchema)(
				rawget(value, fieldName),
				ctx,
				joinPath(path, fieldName),
				depth + 1
			)
			if parsedOk then
				out[fieldName] = parsed
			end
		end
		return #ctx.issues == 0, out
	end)
end

--[=[
	Accepts a table whose keys and values match the given schemas.

	```lua
	local inventory = Schema.map(
		Schema.string({ min = 1 }),
		Schema.number({ min = 0, integer = true })
	)
	inventory.parse({ wood = 4, stone = 10 }) -- { wood = 4, stone = 10 }
	local result = inventory.safeParse({ wood = -1 })
	-- result.success == false, result.error.issues[1].path == { "wood" }
	```

	@param keySchema Schema<K> -- Schema for each key.
	@param valueSchema Schema<V> -- Schema for each value.
	@param options MapOptions? -- `min` and `max` entry counts.
	@return Schema<{ [any]: V }>
]=]
function Schema.map<K, V>(
	keySchema: Schema<K>,
	valueSchema: Schema<V>,
	options: MapOptions?
): Schema<{ [any]: V }>
	if not isSchema(keySchema) or not isSchema(valueSchema) then
		error("Invalid map schema: expected RoCha Schemas for key and value", 0)
	end
	validateRangeOptions(options)
	local min = options and options.min or nil
	local max = options and options.max or nil
	return makeSchema("map", function(value, ctx, path, depth)
		if typeof(value) ~= "table" then
			addIssue(ctx, "invalid_type", path, `Expected map, received {valueTypeName(value)}`)
			return false, nil
		end
		if depth >= ctx.options.maxDepth then
			addIssue(
				ctx,
				"max_depth",
				path,
				`Maximum nesting depth of {ctx.options.maxDepth} exceeded`
			)
			return false, nil
		end
		local entries: { { key: any, value: any } } = {}
		local key: any = nil
		while true do
			local item: any
			key, item = next(value, key)
			if key == nil then
				break
			end
			table.insert(entries, { key = key, value = item })
			if #entries > ctx.options.maxTableEntries then
				addIssue(
					ctx,
					"too_big",
					path,
					`Map has more than the maximum of {ctx.options.maxTableEntries} entries`
				)
				return false, nil
			end
		end
		if min ~= nil and #entries < min then
			addIssue(ctx, "too_small", path, `Map must contain at least {min} entries`)
		end
		if max ~= nil and #entries > max then
			addIssue(ctx, "too_big", path, `Map must contain at most {max} entries`)
		end
		local out: { [any]: V } = {}
		local keyParse = getParse(keySchema)
		local valueParse = getParse(valueSchema)
		for _, entry in entries do
			local keyCtx: ParseContext = { issues = {}, options = ctx.options }
			local keyOk, parsedKey = keyParse(entry.key, keyCtx, {}, 0)
			if not keyOk or #keyCtx.issues > 0 then
				for _, keyIssue in keyCtx.issues do
					addIssue(ctx, keyIssue.code, path, `Invalid map key: {keyIssue.message}`)
				end
			elseif parsedKey == nil or (type(parsedKey) == "number" and parsedKey ~= parsedKey) then
				addIssue(ctx, "invalid_type", path, "Map keys cannot be nil or NaN")
			else
				local pathKey: string | number = if type(entry.key) == "string"
						or type(entry.key) == "number"
					then entry.key
					else tostring(entry.key)
				local valueOk, parsedValue =
					valueParse(entry.value, ctx, joinPath(path, pathKey), depth + 1)
				if valueOk then
					out[parsedKey] = parsedValue
				end
			end
		end
		return #ctx.issues == 0, out
	end)
end

--[=[
	Accepts a value that matches at least one schema in the list.

	```lua
	local id = Schema.union({ Schema.string({ min = 1 }), Schema.number({ integer = true }) })
	id.parse("abc") -- "abc"
	id.parse(42) -- 42
	local result = id.safeParse(false)
	-- result.success == false, result.error.issues[1].code == "invalid_union"
	```

	@param schemas { Schema<any> } -- Non-empty list of alternatives.
	@return Schema<any>
]=]
function Schema.union(schemas: { Schema<any> }): Schema<any>
	if typeof(schemas) ~= "table" or #schemas == 0 then
		error("Invalid union: expected a non-empty array of schemas", 0)
	end
	local branches: { Schema<any> } = {}
	for _, branch in schemas do
		if not isSchema(branch) then
			error("Invalid union: every branch must be a RoCha Schema", 0)
		end
		table.insert(branches, branch)
	end
	return makeSchema("union", function(value, ctx, path, depth)
		local unionErrors: { { Issue } } = {}
		for _, branch in branches do
			local branchCtx: ParseContext = { issues = {}, options = ctx.options }
			local ok, result = getParse(branch)(value, branchCtx, path, depth)
			if ok and #branchCtx.issues == 0 then
				return true, result
			end
			table.insert(unionErrors, branchCtx.issues)
		end
		addIssue(
			ctx,
			"invalid_union",
			path,
			"Value did not match any option in the union",
			unionErrors
		)
		return false, nil
	end)
end

-- Allows `nil` in addition to the wrapped schema. Useful for optional object keys.
-- See `Schema.optional` for docs.
optional = function(schema: Schema<any>): Schema<any>
	if not isSchema(schema) then
		error("Invalid optional schema: expected a RoCha Schema", 0)
	end
	return makeSchema("optional", function(value, ctx, path, depth)
		if value == nil then
			return true, nil
		end
		return getParse(schema)(value, ctx, path, depth)
	end)
end

--[=[
	Allows `nil` in addition to the wrapped schema. Useful for optional object keys.

	```lua
	local nickname = Schema.optional(Schema.string({ max = 20 }))
	nickname.parse(nil) -- nil
	nickname.parse("Ace") -- "Ace"
	print(nickname.safeParse(5).success) -- false
	```

	@param schema Schema<T> -- Schema to wrap.
	@return Schema<T?>
]=]
function Schema.optional<T>(schema: Schema<T>): Schema<T?>
	return optional(schema) :: Schema<T?>
end

local function finiteOrIssue(
	ctx: ParseContext,
	path: Path,
	components: { number },
	label: string
): boolean
	for _, component in components do
		if not isFiniteNumber(component) then
			addIssue(ctx, "not_finite", path, `Expected {label} with finite components`)
			return false
		end
	end
	return true
end

--[=[
	Accepts a Roblox `Vector3` whose components are finite. Must be used in Roblox.

	```lua
	local position = Schema.Vector3()
	position.parse(Vector3.new(1, 2, 3)) -- Vector3.new(1, 2, 3)
	print(position.safeParse("not a vector").success) -- false
	```

	@return Schema<any>
]=]
function Schema.Vector3(): Schema<any>
	return makeSchema("Vector3", function(value, ctx, path, _depth)
		if typeof(value) ~= "Vector3" then
			addIssue(ctx, "invalid_type", path, `Expected Vector3, received {valueTypeName(value)}`)
			return false, nil
		end
		if not finiteOrIssue(ctx, path, { value.X, value.Y, value.Z }, "Vector3") then
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts a Roblox `CFrame` whose components are finite. Must be used in Roblox.

	```lua
	local frame = Schema.CFrame()
	frame.parse(CFrame.new(1, 2, 3)) -- CFrame.new(1, 2, 3)
	print(frame.safeParse(Vector3.new(1, 2, 3)).success) -- false
	```

	@return Schema<any>
]=]
function Schema.CFrame(): Schema<any>
	return makeSchema("CFrame", function(value, ctx, path, _depth)
		if typeof(value) ~= "CFrame" then
			addIssue(ctx, "invalid_type", path, `Expected CFrame, received {valueTypeName(value)}`)
			return false, nil
		end
		local packed = table.pack(value:GetComponents())
		local components: { number } = {}
		for index = 1, 12 do
			components[index] = packed[index]
		end
		if not finiteOrIssue(ctx, path, components, "CFrame") then
			return false, nil
		end
		return true, value
	end)
end

--[=[
	Accepts a Roblox `Instance`, optionally restricted by class name. By default
	subclasses pass via `IsA`; set `exact = true` to require an exact `ClassName`.

	```lua
	local partSchema = Schema.Instance("BasePart")
	local part = Instance.new("Part")
	partSchema.parse(part) -- the Part instance
	print(partSchema.safeParse("Part").success) -- false

	local exact = Schema.Instance("Part", { exact = true })
	print(exact.safeParse(part).success) -- true
	```

	@param className string? -- Class name to check, e.g. `"Part"` or `"BasePart"`.
	@param options InstanceOptions? -- `exact` (default `false`).
	@return Schema<any>
]=]
function Schema.Instance(className: string?, options: InstanceOptions?): Schema<any>
	if className ~= nil and typeof(className) ~= "string" then
		error("Invalid Instance schema: className must be a string or nil", 0)
	end
	local exact = options ~= nil and options.exact == true
	return makeSchema("Instance", function(value, ctx, path, _depth)
		if typeof(value) ~= "Instance" then
			addIssue(
				ctx,
				"invalid_type",
				path,
				`Expected Instance, received {valueTypeName(value)}`
			)
			return false, nil
		end
		if className ~= nil then
			local matches = if exact then value.ClassName == className else value:IsA(className)
			if not matches then
				local qualifier = if exact then "with ClassName" else "of class"
				addIssue(ctx, "invalid_type", path, `Expected Instance {qualifier} "{className}"`)
				return false, nil
			end
		end
		return true, value
	end)
end

return Schema
