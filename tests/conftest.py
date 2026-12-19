import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
for helper_dir in ("unit", "integration"):
    sys.path.insert(0, str(TESTS / helper_dir))
