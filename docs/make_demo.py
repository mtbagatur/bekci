#!/usr/bin/env python3
"""Turn a `script` recording of `bekci audit` into an animated SVG for the README.

    script -q -T timing -c "python3 -I bekci.py audit" typescript
    python3 docs/make_demo.py typescript docs/demo.svg --lines 25

Only the first --lines lines of output are kept (labels and numbers). The
command is typed, the run's wait is shortened to WAIT seconds, then lines appear
one by one and the frame holds before the loop restarts.
"""
import argparse
import html
import re

TYPE_S, WAIT_S, LINE_S, HOLD_S = 1.6, 2.0, 0.22, 9.0
LINE_H, PAD, CHAR_W = 19, 18, 8.4


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("typescript")
    ap.add_argument("out")
    ap.add_argument("--lines", type=int, default=25)
    ap.add_argument("--command", default="bekci audit")
    a = ap.parse_args()
    with open(a.typescript, encoding="utf-8", errors="replace") as f:
        raw = f.read()
    raw = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", raw).replace("\r", "")
    lines = raw.split("\n")
    if lines and lines[0].startswith("Script started"):
        lines = lines[1:]
    lines = lines[: a.lines]
    while lines and not lines[-1].strip():
        lines.pop()

    rows = len(lines) + 2
    width = int(PAD * 2 + CHAR_W * max(60, max(len(x) for x in lines) + 2))
    height = PAD * 2 + 28 + rows * LINE_H
    start = TYPE_S + WAIT_S
    total = start + LINE_S * len(lines) + HOLD_S

    def pct(t):
        return "%.2f%%" % (100.0 * t / total)

    css = [
        "text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;white-space:pre}",
        ".o{fill:#e6edf3}.p{fill:#7ee787}.d{fill:#8b98a5}",
        "@keyframes type{0%%{width:0}%s{width:%dpx}100%%{width:%dpx}}" % (
            pct(TYPE_S), int(CHAR_W * (len(a.command) + 2)), int(CHAR_W * (len(a.command) + 2))),
        "#typed{animation:type %.2fs steps(%d,end) infinite}" % (total, len(a.command)),
    ]
    body = []
    y0 = PAD + 28 + LINE_H
    body.append('<clipPath id="cp"><rect id="typed" x="%d" y="%d" height="%d" width="0"/></clipPath>' % (
        PAD, y0 - 15, LINE_H))
    body.append('<text xml:space="preserve" x="%d" y="%d" class="p" clip-path="url(#cp)">$ %s</text>' % (PAD, y0, html.escape(a.command)))
    for i, line in enumerate(lines):
        t = start + LINE_S * i
        name = "l%d" % i
        css.append("@keyframes %s{0%%,%s{opacity:0}%s,100%%{opacity:1}}" % (name, pct(t), pct(t + 0.01)))
        css.append(".%s{animation:%s %.2fs step-end infinite}" % (name, name, total))
        body.append('<text xml:space="preserve" x="%d" y="%d" class="o %s">%s</text>' % (PAD, y0 + LINE_H * (i + 1), name, html.escape(line)))

    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">' % (width, height, width, height),
        "<style>%s</style>" % "".join(css),
        '<rect width="100%" height="100%" rx="10" fill="#0f1720"/>',
        '<circle cx="%d" cy="%d" r="6" fill="#ff5f57"/><circle cx="%d" cy="%d" r="6" fill="#febc2e"/>'
        '<circle cx="%d" cy="%d" r="6" fill="#28c840"/>' % (PAD + 6, PAD + 4, PAD + 26, PAD + 4, PAD + 46, PAD + 4),
    ] + body + ["</svg>"]
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(svg) + "\n")


if __name__ == "__main__":
    main()
