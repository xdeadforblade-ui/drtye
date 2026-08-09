#!/usr/bin/env python3
import time, pathlib, subprocess, os, sys
from datetime import datetime, timedelta

START = datetime.now()
END = START + timedelta(hours=10)
LOG = pathlib.Path('/home/user/drtye/deobfuscation_lab/infinite_log.txt')

def log(msg):
    print(f"[{datetime.now()}] {msg}")
    try:
        with open(LOG, 'a', encoding='utf-8', errors='ignore') as f:
            f.write(f"[{datetime.now()}] {msg}\n")
    except:
        pass

log(f"Starting infinite deobfuscation until {END}")

iteration = 0
while datetime.now() < END:
    iteration += 1
    log(f"=== Iteration {iteration} ===")
    try:
        # Try to run Luau VM with current mocks
        # This is placeholder for actual deobfuscation logic
        # For now, just sleep and log
        time.sleep(1)
        # Check if transparent source found
        transparent = pathlib.Path('/home/user/drtye/deobfuscation_lab/transparent.lua')
        if transparent.exists() and transparent.stat().st_size > 1000:
            log(f"FOUND TRANSPARENT SOURCE! {transparent.stat().st_size} bytes")
            break
    except Exception as e:
        log(f"Error: {e}")
        time.sleep(5)

log(f"Finished at {datetime.now()}, ran {datetime.now()-START}")
