#!/usr/bin/env python3
"""
LPH Base85 Decoder – Luraph v14.x
Реализация декодера из кода:
P=L(P,d);P=R(P,"z","!!!!!");return R(P,".....",S({},{__index=function(d,L)local R,P,K,N,g=f(L,1,5);local H=(g-33)+(N-33)*85+(K-33)*7225+(P-33)*614125+(R-33)*52200625;R=V("<I4",H);d[L]=R;return R;end}));

Мы декодируем 5 ascii85 символов -> 4 байта little-endian <I4
'z' = shortcut for 0 -> '!!!!!'
"""
import struct, re, sys, pathlib

def decode_lph85(data: str, start_offset: int = 5) -> bytes:
    """
    data: сырая строка внутри [==[LPH:...]==] (без префикса LPH:)
    start_offset: как в Lua L(P,d) – это lua string.sub, 1-indexed. Обычно 5 (skip "V]7S" like header?),
    но иногда 20 если detected sandbox.
    """
    # Lua sub is 1-indexed, so Python slice start = offset-1
    if start_offset > 1:
        payload = data[start_offset-1:]
    else:
        payload = data

    # replace 'z' with '!!!!!'
    payload = payload.replace('z', '!!!!!')

    out = bytearray()
    # ensure we process 5-char groups, ignore remainder <5
    # In Lua, gsub with pattern "....." will match exactly 5 any chars, non-overlapping.
    for i in range(0, len(payload)-4, 5):
        chunk = payload[i:i+5]
        if len(chunk) < 5:
            break
        # decode
        # chunk might contain chars that are not in valid range? In Luraph alphabet, valid is 33-117? But we try anyway.
        try:
            c1, c2, c3, c4, c5 = (ord(ch) for ch in chunk)
        except:
            continue
        # compute H
        H = (c5-33) + (c4-33)*85 + (c3-33)*7225 + (c2-33)*614125 + (c1-33)*52200625
        out.extend(struct.pack('<I', H & 0xFFFFFFFF))
    return bytes(out)

def try_decode_file(lua_path: pathlib.Path):
    text = lua_path.read_text(errors='ignore')
    blobs = re.findall(r'\[==\[LPH:(.*?)\]==\]', text, re.DOTALL)
    print(f"Found {len(blobs)} blobs in {lua_path}")
    for idx, blob in enumerate(blobs):
        for d in [5,20]:
            decoded = decode_lph85(blob, start_offset=d)
            print(f"  Blob {idx} offset {d}: {len(decoded)} bytes, first 32 hex: {decoded[:32].hex()}")
            # try to detect further compression: check magic
            if decoded[:4] == b'\x1bLua':  # Lua bytecode
                print("    -> Looks like Lua bytecode header!")
            if decoded[:2] == b'\x78\x9c' or decoded[:2] == b'\x78\x01' or decoded[:2] == b'\x78\xDA':
                print("    -> zlib header detected")
            # entropy? 
            # try range decoder? We don't have easy range decoder in python, but we have Lua version
            # Save to file for manual inspection
            out_path = lua_path.parent / f"{lua_path.stem}_blob{idx}_d{d}.bin"
            out_path.write_bytes(decoded)
            print(f"    saved to {out_path}")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: base85_decoder.py <file.lua>")
        sys.exit(1)
    for p in sys.argv[1:]:
        try_decode_file(pathlib.Path(p))
