-- Sysprof is implemented for x86 and x64 architectures only.
local ffi = require('ffi')
require('utils').skipcond(
  jit.arch ~= 'x86' and jit.arch ~= 'x64' or jit.os ~= 'Linux'
    or ffi.abi('gc64'),
  jit.arch..' architecture or '..jit.os..
  ' OS is NIY for sysprof'
)

local tap = require('tap')
local jit = require('jit')

local test = tap.test('gh-7264-add-proto-trace-sysprof-default.test.lua')
test:plan(2)

jit.off()
jit.flush()
jit.opt.start('hotloop=1')

local function allocate()
  local a = {}
  for _ = 1, 2 do table.insert(a, 'teststring') end
  return a
end

local chunk = [[
function lua_global_f()
  local a = 'teststring'
end
]]

-- Trace creation during the sysprof runtime.
jit.on()

local res, err = misc.sysprof.start({ mode = 'D' })
assert(res, err)
allocate()
res = misc.sysprof.stop()
test:ok(res, 'trace record in sysprof runtime')

jit.off()

-- Proto creation during the sysprof runtime.
res, err = misc.sysprof.start({ mode = 'D' })
assert(res, err)

res, err = loadstring(chunk)
assert(res, err)
res()

-- luacheck: globals lua_global_f
lua_global_f()
collectgarbage()
res = misc.sysprof.stop()
test:ok(res, 'new proto in sysprof runtime')

jit.on()
os.exit(test:check() and 0 or 1)
