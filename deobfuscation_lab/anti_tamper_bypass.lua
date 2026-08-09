-- Anti-tamper bypass for Luraph v14.x
-- Based on TechHog8984 gist: https://gist.github.com/TechHog8984/2e41a77e1d62b5b9d91a5e84274cdf45
-- Luraph uses pcall with error to get stack trace line numbers, checks if formatting changed.
-- Bypass: intercept pcall and normalize line numbers to 1.

local newcclosure = newcclosure or function(a) return a end
local old_pcall = pcall
pcall = newcclosure(function(...)
    local results = {old_pcall(...)}
    local first = results[1]
    if type(first) == "boolean" and first == false then
        local second = results[2]
        if type(second) == "string" then
            results[2] = (second:gsub(":(%d+)([:\r\n])", ":1%2"))
        end
    end
    return unpack(results)
end)

-- Also hook debug.getinfo to hide line modifications if needed
if debug and debug.getinfo then
    local old_getinfo = debug.getinfo
    debug.getinfo = newcclosure(function(...)
        local info = old_getinfo(...)
        if info and info.currentline then
            -- optional: normalize?
            -- info.currentline = 1
        end
        return info
    end)
end

print("[Bypass] pcall line number bypass installed")

-- Hook string.dump to prevent bytecode stealing detection? Some versions check.
-- Luraph also checks closure integrity via string.dump comparison.

-- If you have Luraph file, put it below this bypass via:
-- loadfile("yourfile.lua")()

-- Example usage:
-- lua5.1 anti_tamper_bypass.lua

local target = arg and arg[1] or "sample_big_1.lua"
print("[*] Attempting to load target: " .. target)
local f, err = io.open(target, "r")
if not f then
    print("[-] Cannot open target: " .. tostring(err))
    return
end
local content = f:read("*a")
f:close()

-- Try to execute with bypass env
local env = getfenv()
local chunk, load_err = loadstring(content, target)
if not chunk then
    print("[-] loadstring failed: " .. tostring(load_err))
    return
end
setfenv(chunk, env)

print("[*] Executing with bypass...")
local ok, res = pcall(chunk)
if ok then
    print("[+] Execution succeeded, returned type: " .. type(res))
    if type(res) == "function" then
        print("[*] Returned function – might be VM entry")
    elseif type(res) == "table" then
        print("[*] Returned table with keys:")
        for k,v in pairs(res) do
            print("    " .. tostring(k) .. " = " .. type(v))
        end
    else
        print("[*] Return value: " .. tostring(res))
else
    print("[-] Execution failed: " .. tostring(res))
end
