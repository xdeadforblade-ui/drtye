-- Luraph v14.7 VM Hook Dumper
-- Попытка захукать VM чтобы выгрузить константы и байткод во время выполнения
-- Поддерживает оба варианта VM: старый LPH base85 + новый buffer VM

local function hook_print(...)
    print("[VM_HOOK]", ...)
end

-- Сохраняем оригиналы
local original_buffer = buffer
local original_string_pack = string.pack
local original_string_unpack = string.unpack
local original_loadstring = loadstring or load
local original_type = type

-- Создаем свой buffer mock для дампа если нет настоящего
if not buffer then
    buffer = {}
    function buffer.fromstring(s) return s end
    function buffer.tostring(b) return b end
    function buffer.create(size) return string.rep("\0", size) end
    function buffer.len(b) return #b end
    function buffer.readu8(b, offset) return string.byte(b, offset+1) or 0 end
    function buffer.readstring(b, offset, len) return string.sub(b, offset+1, offset+len) end
    hook_print("Created mock buffer library")
end

-- Hook load/loadstring to capture decompressed VM code
local captured_chunks = {}
local real_loadstring = loadstring or load

local function capturing_loadstring(code, chunkname, ...)
    chunkname = chunkname or "unknown"
    hook_print("Captured loadstring chunk: " .. tostring(chunkname) .. " size " .. #code)
    -- Save to file
    local safe_name = chunkname:gsub("[^A-Za-z0-9]", "_")
    local filename = "dump_" .. safe_name .. "_" .. #captured_chunks .. ".lua"
    local f = io.open(filename, "w")
    if f then
        f:write("-- Dumped chunk: " .. chunkname .. "\n")
        f:write(code)
        f:close()
        hook_print("Saved to " .. filename)
    end
    table.insert(captured_chunks, {name=chunkname, code=code, size=#code})

    return real_loadstring(code, chunkname, ...)
end

-- Override globals
loadstring = capturing_loadstring
load = capturing_loadstring

-- Hook buffer.fromstring to capture binary payload
local captured_buffers = {}
if buffer and buffer.fromstring then
    local real_fromstring = buffer.fromstring
    buffer.fromstring = function(s)
        hook_print("Captured buffer.fromstring size " .. #s)
        table.insert(captured_buffers, s)
        local f = io.open("dump_buffer_" .. #captured_buffers .. ".bin", "wb")
        if f then
            f:write(s)
            f:close()
        end
        -- hex dump first bytes
        local hex = ""
        for i=1, math.min(32, #s) do
            hex = hex .. string.format("%02X ", string.byte(s,i))
        end
        hook_print("Buffer head hex: " .. hex)
        return real_fromstring(s)
    end
end

-- Hook string.pack to see what is packed
if string.pack then
    local real_pack = string.pack
    string.pack = function(fmt, ...)
        -- hook_print("string.pack fmt=" .. fmt)
        return real_pack(fmt, ...)
    end
end

-- Hook game:GetService for Roblox env simulation
if not game then
    game = {}
    function game:GetService(name)
        hook_print("game:GetService(" .. tostring(name) .. ") mocked")
        if name == "EncodingService" then
            return {
                DecompressBuffer = function(self, buf)
                    hook_print("EncodingService:DecompressBuffer called, size " .. tostring(#buf))
                    -- In real Roblox this decompresses zstd? We'll just return same
                    return buf
                end
            }
        end
        return {}
    end
end

-- Now attempt to load target file
local target = arg[1] or "sample_big_1.lua"
hook_print("Target: " .. target)

local file = io.open(target, "rb")
if not file then
    hook_print("Cannot open target")
    return
end
local content = file:read("*a")
file:close()

hook_print("Loaded target " .. #content .. " bytes")

-- Wrap execution with xpcall for stack trace
local func, err = real_loadstring(content, target)
if not func then
    hook_print("Load failed: " .. tostring(err))
    return
end

hook_print("Executing target with hooks...")

-- Provide SCRIPT_KEY global if needed (for initv4)
_G.SCRIPT_KEY = "KEYLESS"
getgenv = getgenv or function() return _G end
getgenv().SCRIPT_KEY = "KEYLESS"

-- Mock Roblox globals that Luraph might expect
_G.game = game
_G.buffer = buffer
_G.bit32 = bit32 or {
    band = function(a,b) return a & b end,
    bor = function(a,b) return a | b end,
    bxor = function(a,b) return a ~ b end,
    -- fallback for older Lua without bit ops: use implementation via math?
}

local ok, result = pcall(func, "test_arg")
if not ok then
    hook_print("Execution error: " .. tostring(result))
else
    hook_print("Execution ok, result type: " .. type(result))
    if type(result) == "table" then
        for k,v in pairs(result) do
            hook_print("  result[" .. tostring(k) .. "] = " .. type(v))
        end
    elseif type(result) == "function" then
        hook_print("Result is function, calling with dummy buffer if possible")
        if #captured_buffers > 0 then
            local ok2, res2 = pcall(result, captured_buffers[1])
            hook_print("Called returned function, ok=" .. tostring(ok2) .. " res type " .. type(res2))
        end
    end
end

hook_print("Captured " .. #captured_chunks .. " lua chunks, " .. #captured_buffers .. " buffers")
