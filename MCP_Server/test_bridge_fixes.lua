-- Offline unit tests for the bridge fixes (watchpoint hit width, scan alignment, evaluate_lua results).
-- Run:  python MCP_Server/run_lua_test.py MCP_Server/test_bridge_fixes.lua   (uses CE's lua53-64.dll)
--   or: lua5.3 MCP_Server/test_bridge_fixes.lua
-- Loads the WHOLE bridge into a sandbox env whose CE API is stubbed; nothing touches a real process.
local here = (arg and arg[0] and arg[0]:match("^(.*)[/\\]")) or "."

---------------------------------------------------------------------------------------------- stubs
local mem = {}                                  -- byte-addressed fake memory
local function poke(addr, value, size)
  for i = 0, size - 1 do mem[addr + i] = (value >> (8 * i)) & 0xFF end
end
local function peek(addr, size)
  local v = 0
  for i = size - 1, 0, -1 do
    local b = mem[addr + i]
    if b == nil then return nil end
    v = (v << 8) | b
  end
  return v
end

local captured = {}   -- debug_setBreakpoint callbacks, last firstScan args
local env = {
  -- CE constants (any distinct values work; the bridge only compares them)
  fsmNotAligned = 0, fsmAligned = 1, fsmLastDigits = 2,
  vtByte = 0, vtWord = 1, vtDword = 2, vtQword = 3, vtSingle = 4, vtDouble = 5, vtString = 6,
  vtByteArray = 8, vtBinary = 7, vtPointer = 12, vtAutoAssembler = 13, vtCustom = 14, vtGrouped = 15,
  soExactValue = 0, soValueBetween = 1, soBiggerThan = 2, soSmallerThan = 3, soIncreasedValue = 4,
  soIncreasedValueBy = 5, soDecreasedValue = 6, soDecreasedValueBy = 7, soChanged = 8, soUnchanged = 9,
  soUnknownValue = 10,
  rtRounded = 1, rtTruncated = 2, rtExtremerounded = 3,
  bptExecute = 0, bptAccess = 1, bptWrite = 2, bpmDebugRegister = 1, bpmInt3 = 0, co_run = 0,
  RIP = 0x140001000, RSP = 0x7FF000, RAX = 0, RBX = 0, RCX = 0, RDX = 0, RSI = 0, RDI = 0, RBP = 0,
  R8 = 0, R9 = 0, R10 = 0, R11 = 0, R12 = 0, R13 = 0, R14 = 0, R15 = 0, EFLAGS = 0,
  -- CE functions
  createThread = function()
    local th = { Terminated = false }
    function th.terminate() th.Terminated = true end
    captured.threads = captured.threads or {}
    captured.threads[#captured.threads + 1] = th
    return th
  end,
  targetIs64Bit = function() return true end,
  getOpenedProcessID = function() return 1234 end,
  getAddressSafe = function(s) return tonumber(s) end,
  disassemble = function(a) return string.format("%X - nop", a) end,
  debug_continueFromBreakpoint = function() end,
  debug_removeBreakpoint = function() end,
  debug_getBreakpointList = function() return {} end,
  debug_setBreakpoint = function(addr, size, trigger, method, cb)
    captured.bp = { addr = addr, size = size, trigger = trigger, cb = cb }
    return true
  end,
  readBytes = function(a, n, asTable)
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = mem[a + i] or 0 end
    if asTable then return t end
    return table.unpack(t)
  end,
  readByte = function(a) return peek(a, 1) end,
  readSmallInteger = function(a) return peek(a, 2) end,
  readInteger = function(a) return peek(a, 4) end,
  readQword = function(a) return peek(a, 8) end,
  readPointer = function(a) return peek(a, 8) end,
  createMemScan = function()
    local ms = {}
    function ms.firstScan(...) captured.firstScan = { ... } end
    function ms.nextScan(...) captured.nextScan = { ... } end
    function ms.waitTillDone() end
    function ms.getProgress() return {} end
    function ms.destroy() end
    return ms
  end,
  createFoundList = function()
    return { initialize = function() end, getCount = function() return 0 end, Count = 0,
             destroy = function() end, deinitialize = function() end }
  end,
}
-- anything else the bridge touches at load time becomes a stable no-op stub
-- standard library comes from _G; other CE globals stay nil (the bridge feature-tests some with `if x then`)
setmetatable(env, { __index = _G })
env.print = function() end   -- keep the bridge's startup log quiet

local src = assert(io.open(here .. "/ce_mcp_bridge.lua", "rb")):read("a")
local function loadBridge() assert(load(src, "@ce_mcp_bridge.lua", "t", env))() end
loadBridge()

---------------------------------------------------------------------------------------------- tests
local TESTS = {}
local function T(name, fn) TESTS[#TESTS + 1] = { name, fn } end
local function eq(got, want, what)
  if got ~= want then error(string.format("%s: expected %s, got %s", what, tostring(want), tostring(got)), 2) end
end

local function hitValue(size, value)
  for k in pairs(mem) do mem[k] = nil end
  poke(0x1000, value, size)
  poke(0x1000 + size, 0x14, 8)          -- a neighbouring field that must NOT leak into the value
  local id = "w" .. size
  local r = env.cmd_set_data_breakpoint({ address = "0x1000", id = id, size = size, access_type = "w" })
  assert(r.success, "set_data_breakpoint failed: " .. tostring(r.error))
  captured.bp.cb()
  local hits = env.cmd_get_breakpoint_hits({ id = id })
  env.cmd_remove_breakpoint({ id = id })
  return hits.hits[1].value
end

T("data_breakpoint_hit_value_matches_size_4", function() eq(hitValue(4, 20), 20, "4-byte hit value") end)
T("data_breakpoint_hit_value_matches_size_1", function() eq(hitValue(1, 0x7F), 0x7F, "1-byte hit value") end)
T("data_breakpoint_hit_value_matches_size_2", function() eq(hitValue(2, 0x1234), 0x1234, "2-byte hit value") end)
T("data_breakpoint_hit_value_matches_size_8", function()
  eq(hitValue(8, 0x0102030405060708), 0x0102030405060708, "8-byte hit value")
end)

local function scanAlign(params)
  captured.firstScan = nil
  env.cmd_scan_all(params)
  local a = captured.firstScan
  assert(a, "firstScan was not called")
  return a[9], a[10]
end

T("scan_all_float_is_4_aligned_by_default", function()
  local t, p = scanAlign({ type = "float", value = "1", scan_option = "exact" })
  eq(t, env.fsmAligned, "alignment type") eq(p, "4", "alignment param")
end)
T("scan_all_double_is_8_aligned_by_default", function()
  local t, p = scanAlign({ type = "double", value = "1", scan_option = "exact" })
  eq(t, env.fsmAligned, "alignment type") eq(p, "8", "alignment param")
end)
T("scan_all_aligned_false_scans_every_byte", function()
  local t, p = scanAlign({ type = "dword", value = "1", scan_option = "exact", aligned = false })
  eq(t, env.fsmNotAligned, "alignment type") eq(p, "1", "alignment param")
end)
T("scan_all_byte_is_not_aligned", function()
  local t, p = scanAlign({ type = "byte", value = "1", scan_option = "exact" })
  eq(t, env.fsmNotAligned, "alignment type") eq(p, "1", "alignment param")
end)
T("persistent_first_scan_dword_is_4_aligned_by_default", function()
  assert(env.cmd_create_persistent_scan({ name = "p" }).success)
  captured.firstScan = nil
  env.cmd_persistent_scan_first_scan({ name = "p", type = "dword", scan_option = "unknown" })
  local a = assert(captured.firstScan, "firstScan was not called")
  eq(a[9], env.fsmAligned, "alignment type") eq(a[10], "4", "alignment param")
  env.cmd_persistent_scan_destroy({ name = "p" })
end)

T("evaluate_lua_scalar_result_unchanged", function()
  local r = env.cmd_evaluate_lua({ code = "return 42" })
  eq(r.success, true, "success") eq(r.result, "42", "result")
end)
T("evaluate_lua_captures_print_output", function()
  local r = env.cmd_evaluate_lua({ code = "print('hi', 3) print('second') return 1" })
  eq(r.success, true, "success") eq(r.output, "hi\t3\nsecond", "output")
end)
T("evaluate_lua_returns_tables_and_multiple_values", function()
  local r = env.cmd_evaluate_lua({ code = "return {a = 1, b = {2, 3}}, 'x'" })
  eq(r.success, true, "success")
  eq(type(r.results), "table", "results type")
  eq(r.results[1].a, 1, "results[1].a") eq(r.results[1].b[2], 3, "results[1].b[2]") eq(r.results[2], "x", "results[2]")
  assert(r.result:find('"a":1', 1, true), "result should be JSON text of the table, got " .. tostring(r.result))
end)
T("evaluate_lua_globals_still_global", function()
  local r = env.cmd_evaluate_lua({ code = "BRIDGE_TEST_GLOBAL = 5 return BRIDGE_TEST_GLOBAL" })
  eq(r.result, "5", "result") eq(rawget(env, "BRIDGE_TEST_GLOBAL"), 5, "global landed in the bridge's _ENV")
end)
T("evaluate_lua_error_has_traceback", function()
  local r = env.cmd_evaluate_lua({ code = "local function inner() error('boom') end\ninner()" })
  eq(r.success, false, "success")
  assert(r.error:find("boom", 1, true), "error text: " .. tostring(r.error))
  assert(type(r.traceback) == "string" and r.traceback:find("inner", 1, true), "traceback: " .. tostring(r.traceback))
end)
T("evaluate_lua_print_restored_after_error", function()
  env.cmd_evaluate_lua({ code = "print('x') error('fail')" })
  local r = env.cmd_evaluate_lua({ code = "print('after') return 1" })
  eq(r.output, "after", "output of the next call")
end)

T("reexecuting_script_stops_previous_worker", function()
  local before = #captured.threads
  local firstWorker = captured.threads[before]
  loadBridge()                                   -- what File > Execute Script / dofile does again
  eq(#captured.threads, before + 1, "a new worker was started")
  eq(firstWorker.Terminated, true, "previous worker terminated")
  eq(captured.threads[before + 1].Terminated, false, "new worker still running")
end)

---------------------------------------------------------------------------------------------- runner
local out, fails = {}, 0
for _, t in ipairs(TESTS) do
  local ok, err = pcall(t[2])
  out[#out + 1] = (ok and "PASS " or "FAIL ") .. t[1] .. (ok and "" or ("  -- " .. tostring(err)))
  if not ok then fails = fails + 1 end
end
out[#out + 1] = fails == 0 and "ALL PASS" or (fails .. " FAILED")
local report = table.concat(out, "\n")
if not RUN_LUA_TEST then print(report) end   -- plain `lua` run; run_lua_test.py prints the return value
return report
