import subprocess, sys, pathlib, os, tempfile
root = pathlib.Path('.').resolve()
files = sorted(set(root.rglob('test_*.py')) | set(root.rglob('*_test.py')))
files = [f for f in files if 'archive' not in f.parts and 'AOUN_backup' not in f.parts]
passed, failed = [], []
for f in files:
    print(f'--- {f.relative_to(root)}')
    env = dict(os.environ, PYTHONPATH=f'{root}:{f.parent}')
    try:
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run([sys.executable, str(f)], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=30, env=env, cwd=td)
        ok = r.returncode == 0
        if not ok:
            print((r.stderr or r.stdout).strip().splitlines()[-1:])
    except subprocess.TimeoutExpired:
        ok = False
        print('TIMEOUT')
    (passed if ok else failed).append(str(f.relative_to(root)))
    print('PASS' if ok else 'FAIL')
print(f'\nSUMMARY: {len(passed)}/{len(files)} passed')
for f in failed:
    print('FAILED:', f)
sys.exit(1 if failed else 0)
