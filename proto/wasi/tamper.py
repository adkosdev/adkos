"""Flips one byte of a precompiled module at 60 random places and runs it:
Wasmtime does not check the native code it loads."""
import collections, random, subprocess, sys

host, cwasm, sandbox = sys.argv[1:4]
data = open(cwasm, 'rb').read()
random.seed(1)
seen = collections.Counter()
for _ in range(60):
    at = random.randrange(4096, len(data) - 4096)
    changed = bytearray(data)
    changed[at] ^= 0x5A
    open('/tmp/tampered.cwasm', 'wb').write(changed)
    run = subprocess.run([host, 'run', '/tmp/tampered.cwasm', sandbox, 'ok'], capture_output=True, timeout=30)
    out = (run.stdout + run.stderr).decode(errors='replace')
    if run.returncode < 0:
        seen[f'host killed by signal {-run.returncode}'] += 1
    elif out.startswith('ok') and 'finished' in out:
        seen['ran normally'] += 1
    else:
        seen['refused or trapped'] += 1
for what, count in seen.most_common():
    print(count, what)
