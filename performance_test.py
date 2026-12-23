import time
import subprocess
print("=== AOUN Performance Test ===")
start = time.time()
subprocess.run(["python3", "test_suite_100.py"], capture_output=True)
end = time.time()
elapsed = end - start
print(f"100 attacks in {elapsed:.2f} seconds")
print(f"Speed: {100/elapsed:.1f} attacks/sec")
if elapsed < 5:
    print("PERFORMANCE: PASS - FAST")
else:
    print("PERFORMANCE: SLOW - Needs optimization")
