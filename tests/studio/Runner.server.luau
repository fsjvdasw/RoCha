--!strict
-- Roblox-only test runner. Build the test place with:
--   rojo build --output RoChaTests.rbxl tests/studio.project.json
-- Then press Play (F5) in Studio and check the Output window.

local ReplicatedStorage = game:GetService("ReplicatedStorage")

local testsFolder = ReplicatedStorage:WaitForChild("RoChaTests")
local harnessInstance = testsFolder:WaitForChild("Harness")
local specsFolder = testsFolder:WaitForChild("Specs")

if not harnessInstance:IsA("ModuleScript") then
	error("RoChaTests.Harness must be a ModuleScript")
end

local Harness = require(harnessInstance)

for _, child in specsFolder:GetChildren() do
	if child:IsA("ModuleScript") then
		require(child)
	end
end

local result = Harness.run()
if result.failed > 0 then
	error(`RoCha Studio tests failed: {result.failed} test(s) failed`)
end
print(`RoCha Studio tests passed: {result.passed}`)
