"""Render the experimental SVG figures from regenerated CSV tables."""
import argparse
import csv
from html import escape
from math import ceil, floor
from pathlib import Path


INK, MUTED, GRID = "#16304a", "#42566a", "#d8e0e8"
DEFAULT, MATCHED = "#005d86", "#8a4c16"
WINS, TIES, LOSSES = "#06735e", "#dbe5ee", "#ab3848"
ENDPOINTS = (
    ("reachable_ands", "Reachable ANDs"),
    ("max_output_depth", "Summed circuit maximum depths"),
)
PROTOCOLS = {"A": "Default", "B": "Matched ceiling"}


def label(x, y, value, *, size=14, color=INK, anchor="start", weight=400):
    return (f'<text x="{x:g}" y="{y:g}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{escape(str(value))}</text>')


def rectangle(x, y, width, height, color):
    return f'<rect x="{x:g}" y="{y:g}" width="{width:g}" height="{height:g}" fill="{color}"/>'


def line(x1, y1, x2, y2, color=GRID):
    return f'<line x1="{x1:g}" y1="{y1:g}" x2="{x2:g}" y2="{y2:g}" stroke="{color}"/>'


def legend(x, y, name, color):
    return [rectangle(x, y - 12, 13, 13, color), label(x + 21, y, name, size=13)]


def heading(title, caption):
    return [label(24, 34, title, size=23, weight=700), label(24, 57, caption, color=MUTED)]


def write_svg(path, width, height, title, description, elements):
    opening = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
               f'width="{width}" height="{height}" role="img" aria-labelledby="title description">')
    path.write_text("\n".join([opening, f'<title id="title">{escape(title)}</title>',
                               f'<desc id="description">{escape(description)}</desc>',
                               rectangle(0, 0, width, height, "#ffffff"),
                               '<g font-family="system-ui, sans-serif">', *elements, '</g>', '</svg>']) + "\n",
                    encoding="utf-8")


def structural(path, arms):
    title = "Structural results by arm"
    caption = "Each total covers 38 circuits. Matched ceiling arms are B3–B5."
    shapes = heading(title, caption)
    shapes += legend(24, 85, "Default", DEFAULT) + legend(132, 85, "Matched ceiling", MATCHED)
    for index, (metric, name) in enumerate(ENDPOINTS):
        x0, y0, width = 80 + 454 * index, 334, 336
        tick = 1000 if index == 0 else 500
        domain = ceil(max(int(row[metric]) for row in arms.values()) / tick) * tick
        shapes.append(label(x0, 115, name, size=16, weight=650))
        for value in range(0, domain + 1, tick):
            y = y0 - value * 190 / domain
            shapes.extend([line(x0, y, x0 + width, y), label(x0 - 8, y + 4, f"{value:,}", anchor="end", size=12)])
        for i in range(6):
            arm = f"b{i}"
            center = x0 + 28 + i * 56
            shapes.append(label(center, y0 + 21, arm.upper(), anchor="middle", weight=600))
            protocols = [("A", DEFAULT)] if i < 3 else [("A", DEFAULT), ("B", MATCHED)]
            for j, (protocol, color) in enumerate(protocols):
                x = center if i < 3 else center - 13 + j * 26
                value = int(arms[protocol, arm][metric])
                height = 190 * value / domain
                shapes.append(rectangle(x - 10, y0 - height, 20, height, color))
    write_svg(path, 920, 375, title, caption + " The numeric results are in the accompanying tables.", shapes)


def tradeoffs(path, arms):
    title = "Reachable AND and depth trade-off"
    caption = "Pooled reductions from the shared compact B2 reference across 38 circuits."
    shapes = heading(title, caption)
    base = arms["A", "b2"]
    points = {}
    for protocol in PROTOCOLS:
        for arm in ("b3", "b4", "b5"):
            result = arms[protocol, arm]
            points[protocol, arm] = tuple(100 * (int(base[k]) - int(result[k])) / int(base[k]) for k, _ in ENDPOINTS)
    colors = {"b3": DEFAULT, "b4": WINS, "b5": MATCHED}
    for x, (arm, name) in zip((24, 179, 329), (("b3", "B3 Balance"), ("b4", "B4 Rewrite"), ("b5", "B5 Combined"))):
        shapes += legend(x, 84, name, colors[arm])

    widths, depths = zip(*points.values())
    x_min, x_max = min(0, floor(min(widths))), max(2, ceil(max(widths)))
    y_min, y_max = min(0, 5 * floor(min(depths) / 5)), max(5, 5 * ceil(max(depths) / 5))
    for panel, (protocol, name) in enumerate(PROTOCOLS.items()):
        left, bottom, width, height = 94 + 451 * panel, 357, 309, 221
        shapes.append(label(left, 116, name, size=16, weight=650))
        for tick in range(x_min, x_max + 1):
            x = left + width * (tick - x_min) / (x_max - x_min)
            shapes += [line(x, bottom - height, x, bottom), label(x, bottom + 20, f"{tick}%", anchor="middle", size=12)]
        for tick in range(y_min, y_max + 1, 5):
            y = bottom - height * (tick - y_min) / (y_max - y_min)
            shapes += [line(left, y, left + width, y), label(left - 9, y + 4, f"{tick}%", anchor="end", size=12)]
        for arm in colors:
            dx, dy = points[protocol, arm]
            x = left + width * (dx - x_min) / (x_max - x_min)
            y = bottom - height * (dy - y_min) / (y_max - y_min)
            shapes.append(f'<circle cx="{x:g}" cy="{y:g}" r="5" fill="{colors[arm]}"><title>'
                          f'{arm.upper()}: {dx:.2f}% fewer reachable ANDs, {dy:.2f}% lower summed depth</title></circle>')
        shapes.append(label(left + width / 2, 401, "Reachable AND reduction", anchor="middle"))
    shapes.append('<g transform="translate(31 249) rotate(-90)">'
                  + label(0, 0, "Summed max-depth reduction", anchor="middle") + '</g>')
    write_svg(path, 920, 425, title, caption + " Higher values indicate larger structural reductions.", shapes)


def outcomes(path, comparisons):
    title = "B5 paired outcomes"
    caption = "Counts across 38 circuits per protocol. Lower AND count and depth win."
    shapes = heading(title, caption)
    categories = (("gains", "Win", WINS), ("ties", "Tie", TIES), ("regressions", "Loss", LOSSES))
    for i, (_, name, color) in enumerate(categories):
        shapes += legend(24 + i * 78, 85, name, color)
    for panel, (protocol, name) in enumerate(PROTOCOLS.items()):
        shapes.append(label(24 + 450 * panel, 115, name, size=16, weight=650))
        y = 135
        for baseline in ("b3", "b4"):
            for metric, label_text in (("reachable_ands", "reachable ANDs"), ("max_output_depth", "max depth")):
                row = comparisons[protocol, f"{baseline}-b5", "all", metric]
                count = int(row["scheduled"])
                x = 24 + 450 * panel
                values = [int(row[key]) for key, _, _ in categories]
                shapes += [label(x, y + 11, f"vs {baseline.upper()} · {label_text}", weight=600),
                           label(x + 410, y + 11, " / ".join(map(str, values)), anchor="end", size=13)]
                for value, (_, _, color) in zip(values, categories):
                    width = value * 410 / count
                    shapes.append(rectangle(x, y + 19, width, 12, color))
                    x += width
                y += 45
    write_svg(path, 920, 328, title, caption + " Read values in win, tie, loss order.", shapes)


def read_table(path, fields):
    with path.open(newline="") as stream:
        return {tuple(row[k] for k in fields): row for row in csv.DictReader(stream, strict=True)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tables", type=Path, required=True, help="output directory from reproduce_tables.py")
    parser.add_argument("--output", type=Path, required=True, help="directory for regenerated SVGs")
    args = parser.parse_args()
    arms = read_table(args.tables / "arm-totals.csv", ("protocol", "arm"))
    comparisons = read_table(args.tables / "comparison-strata.csv", ("protocol", "comparison", "stratum", "endpoint"))
    args.output.mkdir(parents=True, exist_ok=True)
    structural(args.output / "structural-results.svg", arms)
    tradeoffs(args.output / "structural-tradeoffs.svg", arms)
    outcomes(args.output / "b5-paired-outcomes.svg", comparisons)


if __name__ == "__main__":
    main()
