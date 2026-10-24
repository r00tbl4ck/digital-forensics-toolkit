"""Child process for memory-scanner tests: holds known values and reacts to stdin commands."""
import ctypes
import sys

score = ctypes.c_int32(48151623)
health = ctypes.c_double(77.25)
name = ctypes.create_string_buffer(b"DFT-memscan-marker-Zq9", 32)
print(ctypes.addressof(score), ctypes.addressof(health), ctypes.addressof(name), flush=True)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "inc":
        score.value += 5
    elif cmd == "hit":
        health.value -= 10.5
    print(score.value, health.value, name.value.decode(), flush=True)
import time  # noqa: E402  (keep running after stdin closes, so the process can still be scanned)
while True:
    time.sleep(3600)
