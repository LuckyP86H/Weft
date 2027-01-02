"""How long do search and link suggestions take? ``uv run python scripts/benchmark.py 1000``

Builds a made-up vault in a temporary folder, mostly English with some Chinese,
and times each call twice: the first scrubs the notes, the second finds them in
memory. Run it before and after a change to ``scrub``, ``reading``, ``search``
or ``links``.
"""

import random
import sys
import tempfile
import time
from pathlib import Path

from weft import cache
from weft.reading import clear_cache
from weft.links import suggest_links
from weft.search import search
from weft.vault import Vault

ROOT = Path(__file__).resolve().parent.parent
CHINESE = "今天和同事讨论了缓存与数据库的一致性：先更新数据库，再删除缓存。状态：进行中。\n"


def build(folder: Path, count: int) -> None:
    """Write ``count`` notes of about 3,000 characters, cut from Weft's own docs."""
    pick = random.Random(1)
    source = (ROOT / "README.md").read_text("utf-8") + (ROOT / "WEFT.md").read_text("utf-8")
    for i in range(count):
        area = folder / f"area {i % 20}"
        area.mkdir(exist_ok=True)
        start = pick.randrange(len(source) - 2500)
        body = source[start : start + 2500]
        text = f"---\ntitle: note {i}\n---\n{body}\n{CHINESE * 8}rare{i:05d}\n"
        (area / f"note {i}.md").write_text(text, encoding="utf-8")


def main() -> None:
    """Print one line per call: how long it took the first and the second time."""
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    cache.SETTLE_NS = 0  # the notes are seconds old, which would keep them out
    calls = {
        "search, rare word": lambda vault: search(vault, "rare00007"),
        "search, common word": lambda vault: search(vault, "weft"),
        "suggest links": lambda vault: suggest_links(vault, text="缓存 scrubber"),
    }
    print(f"{count} notes              first   again")
    for name, call in calls.items():
        with tempfile.TemporaryDirectory() as folder:
            clear_cache()  # each call starts cold, as a fresh server would
            build(Path(folder), count)
            vault = Vault(Path(folder))
            took = []
            for _ in range(2):
                start = time.perf_counter()
                call(vault)
                took.append(time.perf_counter() - start)
        print(f"{name:20}{took[0]:8.2f}s{took[1]:7.2f}s")


if __name__ == "__main__":
    main()
