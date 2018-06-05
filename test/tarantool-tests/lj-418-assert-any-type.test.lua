local tap = require('tap')

-- See also https://github.com/LuaJIT/LuaJIT/issues/418.
local test = tap.test('lj-418-asset-any-type')
test:plan(1)

local retv = {}

local st, obj = pcall(assert, false, retv)
assert(not st, 'pcall fails')

test:ok(obj == retv, 'assert function take non-string argument')

os.exit(test:check() and 0 or 1)
