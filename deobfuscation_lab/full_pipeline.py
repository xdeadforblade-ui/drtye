#!/usr/bin/env python3
"""
Full Luraph v14.7 Deobfuscation Pipeline
Пытается все доступные бесплатные методы:

1. Статический анализ (наш analyzer + vfxecho + mehCake)
2. Base85 декодинг LPH блобов
3. Попытка запустить Lua hook дампер (если есть lua5.1/luajit)
4. Константный дамп через regex
5. Попытка использовать De4Lua (если установлен nodejs)

Запускается против целевого файла lua.lua или любого переданного аргументом.
"""

import pathlib, subprocess, sys, re, json, os, shutil

ROOT = pathlib.Path(__file__).parent
TARGETS = []

def log(msg):
    print(f"[PIPELINE] {msg}")

def run_cmd(cmd, cwd=None, timeout=30):
    try:
        res = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired as e:
        return -1, e.stdout or "", e.stderr or "" + "\nTIMEOUT"
    except Exception as ex:
        return -1, "", str(ex)

def static_analysis(target: pathlib.Path):
    log(f"Running static analysis on {target}")
    code, out, err = run_cmd(f'python3 static_analyzer_v14_7.py "{target}"', cwd=ROOT)
    print(out)
    if err:
        print(err)

def base85_decode(target: pathlib.Path):
    log(f"Running base85 decoder on {target}")
    code, out, err = run_cmd(f'python3 base85_decoder.py "{target}"', cwd=ROOT)
    print(out)
    if err:
        print(err)

def try_vfxecho(target: pathlib.Path):
    log("Trying vfxecho analyzer (luraph_deobfuscator.py) if present")
    vfx_path = pathlib.Path("/tmp/obfuscated-lua/luraph_deobfuscator.py")
    if vfx_path.exists():
        code, out, err = run_cmd(f'python3 {vfx_path} "{target}"')
        print(out[:5000])
        if err:
            print(err[:2000])
    else:
        log("vfxecho tool not found, skipping")

def try_mehCake(target: pathlib.Path):
    log("Trying mehCake deobfuscator (most advanced free, up to v14.4)")
    meh_path = pathlib.Path("/tmp/luraph-deobfuscator-py/main.py")
    if meh_path.exists():
        # detect only
        code, out, err = run_cmd(f'python3 {meh_path} "{target}" --detect-only --verbose', cwd="/tmp/luraph-deobfuscator-py", timeout=15)
        print(out[:5000])
        # try with --force
        code2, out2, err2 = run_cmd(f'python3 {meh_path} "{target}" --force --verbose', cwd="/tmp/luraph-deobfuscator-py", timeout=30)
        print(out2[:8000])
        if err2:
            print(err2[:2000])
    else:
        log("mehCake tool not found")

def try_lua_hooks(target: pathlib.Path):
    log("Trying Lua VM hook dumper (requires lua5.1)")
    lua_bin = shutil.which("lua5.1") or shutil.which("lua") or shutil.which("luajit")
    if not lua_bin:
        log("Lua not found, skipping dynamic hook")
        return
    log(f"Found lua binary: {lua_bin}")
    # try anti tamper bypass
    bypass_script = ROOT / "anti_tamper_bypass.lua"
    if bypass_script.exists():
        code, out, err = run_cmd(f'{lua_bin} "{bypass_script}" "{target}"', cwd=ROOT, timeout=20)
        print(out[:5000])
        if err:
            print(err[:2000])
    # try vm hook dumper
    vm_hook = ROOT / "vm_hook_dumper.lua"
    if vm_hook.exists():
        code, out, err = run_cmd(f'{lua_bin} "{vm_hook}" "{target}"', cwd=ROOT, timeout=20)
        print(out[:8000])
        if err:
            print(err[:3000])

def try_string_dump(target: pathlib.Path):
    log("Attempting string constant dump via regex")
    content = target.read_text(errors='ignore')
    # find all strings that look like obfuscated but maybe constants after decoding?
    # Look for patterns like 'xxxx' with \x escapes
    strings = re.findall(r"'([^']{4,100})'", content)
    decoded = []
    for s in strings[:200]:
        # try to decode \x and \u{...}
        try:
            # replace unicode escapes \u{65} -> char
            def repl_u(m):
                code = int(m.group(1), 16)
                return chr(code)
            t = re.sub(r'\\u\{([0-9a-fA-F]+)\}', repl_u, s)
            # \x
            t = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1),16)), t)
            # \ddd
            t = re.sub(r'\\(\d{3})', lambda m: chr(int(m.group(1))), t)
            # check if printable and interesting
            if len(t) < 4:
                continue
            # if contains letters and not just random symbols?
            if re.search(r'[A-Za-z]{3,}', t):
                decoded.append((s[:50], t[:100]))
        except:
            pass
    log(f"Found {len(decoded)} potentially decoded strings (first 20):")
    for orig, dec in decoded[:20]:
        print(f"  {orig!r} -> {dec!r}")

def try_de4lua(target: pathlib.Path):
    log("Trying De4Lua (universal, but NO VM support)")
    de4_path = pathlib.Path("/tmp/De4Lua")
    if not de4_path.exists():
        log("De4Lua not cloned, skipping")
        return
    # De4Lua needs nodejs and build
    if not (de4_path / "package.json").exists():
        log("De4Lua package.json missing")
        return
    # Check if built
    code, out, err = run_cmd(f'npm run build', cwd=de4_path, timeout=30)
    # Try run
    # It expects input in tests folder by default, we can try npm run start <input> <output>
    out_path = ROOT / f"{target.stem}_de4lua_out.lua"
    code, out, err = run_cmd(f'npm run start "{target}" "{out_path}"', cwd=de4_path, timeout=20)
    print(out[:3000])
    if err:
        print(err[:2000])
    if out_path.exists():
        log(f"De4Lua output saved to {out_path}, size {out_path.stat().st_size}")

def main():
    global TARGETS
    if len(sys.argv) > 1:
        TARGETS = [pathlib.Path(p) for p in sys.argv[1:]]
    else:
        # default: look for lua.lua in repo root and samples
        candidates = [
            pathlib.Path("/home/user/drtye/lua.lua"),
            pathlib.Path("/home/user/drtye/deobfuscation_lab/sample_v14_7_small.lua"),
            pathlib.Path("/home/user/drtye/deobfuscation_lab/sample_big_1.lua"),
        ]
        TARGETS = [p for p in candidates if p.exists()]

    if not TARGETS:
        print("No targets found. Provide path to Lua file.")
        sys.exit(1)

    for target in TARGETS:
        print("\n" + "="*80)
        print(f"Processing target: {target} ({target.stat().st_size} bytes)")
        print("="*80 + "\n")

        if target.read_text(errors='ignore').strip() in ["yes", "", " "] or target.stat().st_size < 10:
            log(f"File {target} looks like placeholder 'yes' or too small – skipping heavy analysis, but reporting.")
            print(f"File content: {target.read_text(errors='ignore')!r}")
            print("This is NOT Luraph obfuscated. Please provide real file.")
            continue

        static_analysis(target)
        print("\n")
        base85_decode(target)
        print("\n")
        try_string_dump(target)
        print("\n")
        try_vfxecho(target)
        print("\n")
        try_mehCake(target)
        print("\n")
        try_lua_hooks(target)
        print("\n")
        try_de4lua(target)
        print("\n")

        print(f"Finished processing {target}\n")

if __name__ == '__main__':
    main()
