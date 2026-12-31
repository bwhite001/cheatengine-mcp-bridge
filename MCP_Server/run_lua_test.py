#!/usr/bin/env python3
"""Run an offline Lua test file inside Cheat Engine's own Lua 5.3 DLL (no `lua` on PATH needed).

  python MCP_Server/run_lua_test.py MCP_Server/test_bridge_fixes.lua [path\\to\\lua53-64.dll]

The test file must `return` its report; exit code 0 only when the last line is ALL PASS.
`arg[0]` is set to the test path so the file can find ce_mcp_bridge.lua next to it.
"""
import ctypes as C
import os
import sys

DEFAULT_DLL = r"C:\Program Files\Cheat Engine\lua53-64.dll"


def run(path, dll):
    L = C.CDLL(dll)
    L.luaL_newstate.restype = C.c_void_p
    L.luaL_openlibs.argtypes = [C.c_void_p]
    L.lua_tolstring.restype = C.c_char_p
    L.lua_tolstring.argtypes = [C.c_void_p, C.c_int, C.c_void_p]
    L.luaL_loadbufferx.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_char_p]
    L.lua_pcallk.argtypes = [C.c_void_p, C.c_int, C.c_int, C.c_int, C.c_ssize_t, C.c_void_p]
    s = L.luaL_newstate()
    L.luaL_openlibs(s)
    fwd = os.path.abspath(path).replace("\\", "/")
    boot = ("RUN_LUA_TEST = true; arg = {[0] = %r}" % fwd).encode()
    L.luaL_loadbufferx(s, boot, len(boot), b"=boot", None)
    L.lua_pcallk(s, 0, 0, 0, 0, None)
    src = open(path, "rb").read()
    r = L.luaL_loadbufferx(s, src, len(src), ("@" + path).encode(), None)
    if r == 0:
        r = L.lua_pcallk(s, 0, 1, 0, 0, None)
    msg = L.lua_tolstring(s, -1, None)
    text = msg.decode("utf-8", "replace") if msg else "(no result)"
    return ("LUA ERROR: " + text) if r != 0 else text


if __name__ == "__main__":
    out = run(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else DEFAULT_DLL)
    print(out)
    sys.exit(0 if out.strip().splitlines()[-1:] == ["ALL PASS"] else 1)
