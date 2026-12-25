# AOUN - tiny test runner, no pytest needed
import importlib.util, pathlib, traceback, sys
sys.path.insert(0, ".")
passed = failed = 0
for path in sorted(pathlib.Path("strategic_consequence/tests").glob("test_*.py")):
    if "backup" in path.name:
        continue
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception:
        print("IMPORT FAIL", path); traceback.print_exc(); failed += 1; continue
    for name in dir(mod):
        if name.startswith("test_") and callable(getattr(mod, name)):
            try:
                getattr(mod, name)(); print("PASS", path.stem, name); passed += 1
            except Exception:
                print("FAIL", path.stem, name); traceback.print_exc(); failed += 1
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
