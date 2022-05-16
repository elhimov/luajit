-- XXX: PUC Rio Lua 5.1 test suite checks that global variable
-- `_loadfile()` exists and uses it for code loading from test
-- files. If the variable is not defined then suite uses
-- `loadfile()` as default. Same for the `_dofile()`.
-- lua-Harness also uses the same implementation of `dofile()`
-- for the same reason.

-- XXX: Some tests in PUC Rio Lua 5.1 test suite clean `arg`
-- variable, so evaluate this once and use later.
local path_to_sources = arg[0]:gsub("[^/]+$", "")

-- luacheck: no global
function _loadfile(filename)
  return loadfile(path_to_sources..filename)
end

-- luacheck: no global
function _dofile(filename)
  return dofile(path_to_sources..filename)
end

-- XXX: Some tests need more complicated skipconds that can be implemented
-- in Lua, so this function checks if the test was marked as excluded via CLI
-- arg.

-- luacheck: no global
 function is_excluded()
  if #arg == 0 then
    return false
  end

  local exclusions = nil
  for i = 1, #arg do
    local excl_arg = string.match(arg[i], '--exclude=({.+})')

    if excl_arg == nil then
      break
    end

    assert(exclusions == nil, '--exclude was already provided')

    local excl_f, err = loadstring('return ' .. excl_arg)
    assert(excl_f, err)

    local excl = excl_f()
    assert(type(excl) == 'table', '--exclude option must provide a valid array')
    exclusions = excl
  end

  if exclusions == nil then
    return false
  end

  local basename = string.match(arg[0], '[%w%-]+%.test%.lua')
  for _, name in ipairs(exclusions) do
    if basename == name .. '.test.lua' then
      return true
    end
  end
  return false
end
