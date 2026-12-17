--!strict
-- Runs inside Roblox Studio only (needs game, ReplicatedStorage, and Roblox datatypes).

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local testsFolder = ReplicatedStorage:WaitForChild("RoChaTests")

local harnessInstance = testsFolder:WaitForChild("Harness") :: ModuleScript
local Harness = require(harnessInstance)

local rochaInstance = ReplicatedStorage:WaitForChild("RoCha") :: ModuleScript
local RoCha = require(rochaInstance)

Harness.describe("RoCha (Studio)", function()
	Harness.it("loads as a ModuleScript and exports VERSION", function()
		Harness.expect(RoCha.VERSION).toBeType("string")
	end)
end)
