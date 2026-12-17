--!strict

--[=[
	@class RoCha
	RoCha is a free, open-source security toolkit for Roblox. It provides
	Zod-style schema validation and sanitization, server-side building blocks
	for remote hardening, optional client-side detection hooks, and
	cryptography primitives.

	RoCha is **not** an anti-cheat and has not been independently audited.
	Everything on the client is readable and changeable by exploiters, so
	client-side results are advisory only. Roblox does not document a
	cryptographically secure entropy source, so RoCha does not pretend to have
	one; key generation requires entropy supplied by the caller.
]=]
local RoCha = {}

--[=[
	Semantic version of the installed RoCha package.
	@prop VERSION string
	@within RoCha
	@readonly
]=]
RoCha.VERSION = "0.1.0"

table.freeze(RoCha)

return RoCha
