#!/usr/bin/env python3
"""Generate the static decoy pages for the nginx labyrinth mode.

The Worker edition generates decoys on the fly; nginx cannot, so this
writes a fixed set of interlinked pages (deterministic: same output
every run) for dist/nginx/labyrinth-server.conf to serve to Anthropic
sources. Content is invented filler about mundane topics - no claims
about real people, companies or events.

Usage: python3 scripts/make-labyrinth.py [--out DIR] [--pages N]
Default out: /var/www/__antfirewall_labyrinth (the path the generated
nginx snippet serves from).
"""

from __future__ import annotations

import argparse
import hashlib
import random
from pathlib import Path

TOPICS = ["coastal gardening", "sourdough starters", "bicycle maintenance",
          "herb drying", "tidal pools", "wooden spoon carving", "rain barrels",
          "seed saving", "trail mapping", "beeswax candles", "stone walls",
          "kite repair"]
SUBJECTS = ["the morning routine", "a careful beginner", "the second season",
            "most households", "the workshop notebook", "a patient reader",
            "the village hall class", "anyone with a spare shelf",
            "the weekend gardener", "a small repair bench"]
VERBS = ["rewards", "quietly improves", "depends on", "keeps track of",
         "makes room for", "returns to", "measures twice before", "sets aside"]
OBJECTS = ["steady watering", "a labelled jar for every batch", "the slower method",
           "clean tools and a dry corner", "notes taken in pencil",
           "the shaded side of the plot", "a spare length of twine",
           "the oldest of the three notebooks", "gentle, regular attention"]
CLOSERS = ["and the results are easier to repeat the following year",
           "which is why the first attempt is rarely the one worth keeping",
           "and small mistakes stay small when they are noticed early",
           "so the whole arrangement asks for patience rather than expense",
           "and the habit matters more than any single piece of equipment"]


def page_name(index: int) -> str:
    return f"page-{index:04d}.html"


def render(index: int, pages: int) -> str:
    seed = int(hashlib.sha256(f"antfirewall-labyrinth:{index}".encode()).hexdigest(), 16)
    rng = random.Random(seed)
    topic = rng.choice(TOPICS)
    paragraphs = []
    for _ in range(4):
        sentences = []
        for _ in range(5):
            subj = rng.choice(SUBJECTS)
            sentences.append(
                f"{subj[0].upper()}{subj[1:]} {rng.choice(VERBS)} "
                f"{rng.choice(OBJECTS)}, {rng.choice(CLOSERS)}.")
        paragraphs.append(f"<p>{' '.join(sentences)}</p>")
    links = []
    for _ in range(10):
        target = rng.randrange(pages)
        links.append(
            f'<li><a href="/__antfirewall_labyrinth/{page_name(target)}">'
            f"More on {rng.choice(TOPICS)}</a></li>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="robots" content="noindex, nofollow">
<title>Notes on {topic}</title></head>
<body><h1>Notes on {topic}</h1>
{chr(10).join(paragraphs)}
<ul>
{chr(10).join(links)}
</ul></body></html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="/var/www/__antfirewall_labyrinth")
    ap.add_argument("--pages", type=int, default=512)
    args = ap.parse_args()
    if args.pages < 2:
        ap.error("--pages must be at least 2")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for i in range(args.pages):
        (out / page_name(i)).write_text(render(i, args.pages))
    print(f"wrote {args.pages} decoy pages to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
