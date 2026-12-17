--!strict
-- Headless test entry point: `lune run tests/run.luau`.

local process = require("@lune/process")
local Harness = require("./harness")

local specModules = {
	"./specs/smoke.spec",
	"./specs/schema.spec",
	"./specs/sanitize.spec",
	"./specs/guard.spec",
	"./specs/detection.spec",
	"./specs/crypto.spec",
	"./specs/crypto-internal.spec",
}

for _, spec in specModules do
	require(spec)
end

local result = Harness.run()
if result.failed > 0 then
	process.exit(1)
end
