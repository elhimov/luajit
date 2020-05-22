local tap = require('tap')
jit.off()
jit.flush()

local test = tap.test('gh-6163-jit-min-max')
test:plan(1)
--
-- gh-6163: math.min/math.max success with no args
--
local function filler()
  return 1, 1, 1
end

filler()
local r, _ = pcall(function() math.min() end)
test:ok(false == r)

os.exit(test:check() and 0 or 1)
