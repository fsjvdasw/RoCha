---
sidebar_position: 1
---

# Getting Started

RoCha is a free, open-source security toolkit for Roblox written in strict
Luau. It gives you schema validation, input sanitization, guarded remotes,
optional client-side detection hooks, and cryptographic primitives with no
dependencies.

## Install

Add RoCha to your `wally.toml`:

```toml
[dependencies]
RoCha = "fsjvdasw/rocha@0.1.0"
```

Run `wally install`, map the generated `Packages` folder into
`ReplicatedStorage` with Rojo, and require it from a script:

```lua
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local RoCha = require(ReplicatedStorage.Packages.RoCha)
```

Alternatively, build the model directly and place it in `ReplicatedStorage`:

```sh
rojo build --output RoCha.rbxm default.project.json
```

## Validate input

Every schema has a throwing `parse` and a non-throwing `safeParse`:

```lua
local Schema = RoCha.Schema

local Purchase = Schema.object({
	itemId = Schema.string({ min = 1, max = 32 }),
	quantity = Schema.number({ min = 1, max = 10, integer = true }),
})

local result = Purchase.safeParse({ itemId = "sword", quantity = 2 })
if result.success then
	print(result.data.itemId, result.data.quantity)
else
	for _, issue in result.error.issues do
		print(issue.path, issue.code, issue.message)
	end
end
```

## Guard a remote

`RoCha.Guard` applies a per-player rate limit, validates positional arguments
against schemas, and runs an optional permission callback before your handler:

```lua
local remote = Instance.new("RemoteEvent")
remote.Name = "Purchase"
remote.Parent = ReplicatedStorage

local handle = RoCha.Guard.bindEvent(remote, {
	schemas = {
		Schema.string({ min = 1, max = 32 }),
		Schema.number({ min = 1, max = 10, integer = true }),
	},
	rateLimit = { maxCalls = 5, windowSeconds = 1 },
}, function(player, itemId, quantity)
	print(player.Name, "purchased", quantity, itemId)
end)

-- Later:
handle.disconnect()
```

## Next steps

- Browse the full [API reference](/api/), starting with
  [Schema](/api/Schema/), [Sanitize](/api/Sanitize/),
  [Guard](/api/Guard/), [Detection](/api/Detection/), and
  [Crypto](/api/Crypto/).
- Read the [RoCha repository](https://github.com/fsjvdasw/RoCha#readme) for the
  security model, limitations, and development commands.
- Remember that RoCha is **not** an anti-cheat, is **not** independently
  audited, and that everything running on the client is untrusted.
