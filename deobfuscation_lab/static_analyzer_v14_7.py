#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Luraph v14.7 Static Analyzer
Улучшенный анализатор для Luraph v14.7, который детектит обе ветки VM:
- старая ветка: LPH base85 + range decompressor + string.pack
- новая ветка: OOP buffer API + EncodingService.DecompressBuffer
"""

import re
import sys
import pathlib
import collections
from typing import Dict, List

def analyze_file(path: pathlib.Path) -> Dict:
    content = path.read_text(errors='ignore', encoding='utf-8')
    result = {}
    result['path'] = str(path)
    result['size'] = len(content)
    result['lines'] = content.count('\n')+1

    # Version detection
    m = re.search(r'Luraph Obfuscator v([0-9\.]+)', content)
    result['version'] = m.group(1) if m else "unknown"
    result['is_luraph'] = bool(m)

    # LPH blobs
    blobs = re.findall(r'\[==\[LPH:(.*?)\]==\]', content, re.DOTALL)
    result['lph_blob_count'] = len(blobs)
    result['lph_blob_sizes'] = [len(b) for b in blobs]

    # Mixed radix literals (binary and hex)
    mixed = len(re.findall(r'0[Xx][0-9A-Fa-f]+|0[Bb][01_]+', content))
    result['mixed_radix_count'] = mixed

    # Function assignments
    func_defs = re.findall(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function', content)
    result['func_def_count'] = len(func_defs)
    result['unique_funcs'] = len(set(func_defs))
    result['top_funcs'] = collections.Counter(func_defs).most_common(20)

    # Buffer API (new v14.7)
    result['has_buffer'] = 'buffer.fromstring' in content or 'buffer.read' in content
    result['buffer_calls'] = len(re.findall(r'buffer\.\w+', content))

    # EncodingService decompress
    result['has_encoding_service'] = 'DecompressBuffer' in content or 'EncodingService' in content

    # Old VM SoA patterns (v14.2-14.4)
    result['has_SoA'] = all(x in content for x in ['e[Q]', 'u[Q]', 'Y[Q]']) if 'e[Q]' in content else False
    result['SoA_markers'] = {
        'e[Q]': content.count('e[Q]'),
        'u[Q]': content.count('u[Q]'),
        'Y[Q]': content.count('Y[Q]'),
        'L[Q]': content.count('L[Q]'),
        'H[Q]': content.count('H[Q]'),
    }

    # New OOP VM markers (v14.7 buffer)
    result['oop_vm_markers'] = {
        'readu8': content.count('readu8'),
        'readf64': content.count('readf64'),
        'readstring': content.count('readstring'),
        'readi16': content.count('readi16'),
        ':V(': content.count(':V('),
        ':Kw(' : content.count(':Kw('),
    }

    # Anti-tamper
    result['has_pcall_check'] = 'pcall' in content and 'debug' in content
    result['has_string_pack'] = 'string.pack' in content
    result['has_string_char_unpack'] = content.count('string.char') + content.count('string.byte')
    result['has_range_decoder'] = content.count('V[5.0]') > 0 or 'A(_,g)' in content  # crude

    # String literals large
    big_double = re.findall(r'"[^"]{500,}"', content)
    big_single = re.findall(r"'[^']{500,}'", content)
    result['big_strings'] = len(big_double) + len(big_single)

    # Obfuscation techniques list
    techs = []
    if mixed > 100:
        techs.append(f"Mixed radix literals ({mixed})")
    if result['has_buffer']:
        techs.append("Luau buffer API (new v14.7 VM)")
    if result['has_encoding_service']:
        techs.append("EncodingService.DecompressBuffer – zstd-like compression")
    if result['has_string_pack']:
        techs.append("string.pack / string.unpack – binary payload handling")
    if result['lph_blob_count'] > 0:
        techs.append(f"LPH base85 blobs ({result['lph_blob_count']} x)")
    if result['SoA_markers']['e[Q]'] > 0:
        techs.append("Structure of Arrays SoA bytecode (e,u,Y,L,H)")
    if result['oop_vm_markers']['readu8'] > 0 or result['oop_vm_markers']['readf64'] > 0:
        techs.append("OOP VM with buffer.read* dispatch")
    if result['big_strings'] > 0:
        techs.append(f"Large string literals ({result['big_strings']})")
    if result['has_pcall_check']:
        techs.append("Anti-tamper via pcall / debug.getinfo line check")
    if 'return({W=nil,D=game' in content:
        techs.append("Roblox-specific VM (game env)")
    result['techniques'] = techs

    # Security score estimation
    score = 0
    # base
    if result['is_luraph']:
        score += 20
    if result['version'].startswith('14.7'):
        score += 40
    elif result['version'].startswith('14'):
        score += 30
    score += min(result['lph_blob_count']*10, 20)
    if result['has_buffer']:
        score += 15
    if result['has_encoding_service']:
        score += 10
    if result['has_range_decoder']:
        score += 15
    if result['func_def_count'] > 100:
        score += 10
    result['security_score'] = min(score, 100)

    return result

def print_report(r: Dict):
    print("="*80)
    print(f"LURAPH V14.7 ANALYZER REPORT – {r['path']}")
    print("="*80)
    print(f"Size: {r['size']} bytes, Lines: {r['lines']}")
    print(f"Is Luraph: {r['is_luraph']}, Version: {r['version']}")
    print(f"LPH blobs: {r['lph_blob_count']} {r['lph_blob_sizes'][:3]}")
    print(f"Mixed radix tokens: {r['mixed_radix_count']}")
    print(f"Function defs: {r['func_def_count']} unique {r['unique_funcs']}")
    print(f"Top funcs: {r['top_funcs'][:10]}")
    print(f"Has buffer API: {r['has_buffer']} ({r['buffer_calls']} calls)")
    print(f"Has EncodingService: {r['has_encoding_service']}")
    print(f"Has SoA: {r['has_SoA']} {r['SoA_markers']}")
    print(f"OOP markers: {r['oop_vm_markers']}")
    print(f"Big strings: {r['big_strings']}")
    print(f"Has range decoder: {r['has_range_decoder']}")
    print("\nTechniques:")
    for t in r['techniques']:
        print(f"  - {t}")
    print(f"\nSecurity score (0-100, higher = harder to deobfuscate): {r['security_score']}")
    if r['security_score'] >= 80:
        print("  => VERY STRONG, free deobfuscators fail")
    elif r['security_score'] >= 50:
        print("  => STRONG, partial deobfuscation possible")
    else:
        print("  => WEAK")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        # default to lua.lua + samples if exist
        paths = []
        for p in ['/home/user/drtye/lua.lua', '/home/user/drtye/deobfuscation_lab/sample_v14_7_small.lua', '/home/user/drtye/deobfuscation_lab/sample_big_1.lua']:
            pp = pathlib.Path(p)
            if pp.exists():
                paths.append(pp)
        if not paths:
            print("Usage: static_analyzer_v14_7.py <file.lua>")
            sys.exit(1)
    else:
        paths = [pathlib.Path(a) for a in sys.argv[1:]]

    for path in paths:
        if not path.exists():
            print(f"File not found: {path}")
            continue
        res = analyze_file(path)
        print_report(res)
        print("\n")
