import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANONICAL_PATH = ROOT / "harness" / "config" / "runtime_registry.yaml"
MIRROR_PATH = ROOT / "docs" / "governance" / "runtime_registry.yaml"

def generate_mirror():
    if not CANONICAL_PATH.exists():
        print(f"Error: Canonical registry not found at {CANONICAL_PATH}")
        return
        
    MIRROR_PATH.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(CANONICAL_PATH, MIRROR_PATH)
        
    print("✓ Registry mirror generated at docs/governance/runtime_registry.yaml")

if __name__ == "__main__":
    generate_mirror()
