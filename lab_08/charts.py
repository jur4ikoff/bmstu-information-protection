"""Построение диаграмм SVG по численным результатам."""

from html import escape
from math import log10

WIDTH, HEIGHT = 900, 390
LEFT, RIGHT, TOP, BOTTOM = 72, 872, 30, 310
COLORS = ("#0072b2", "#db661d", "#008456", "#a24a88", "#9d7800", "#526074")


def label(x, y, value, anchor="middle"):
    return f'<text x="{x}" y="{y}" text-anchor="{anchor}">{escape(str(value))}</text>'


def line(x1, y1, x2, y2, color="#ccd5de", width=1, dash="none"):
    return (f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
            f'stroke="{color}" stroke-width="{width}" stroke-dasharray="{dash}"/>')


def chart(path, content):
    path.write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
        f'viewBox="0 0 {WIDTH} {HEIGHT}">'
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="white"/>'
        '<g font-family="DejaVu Sans, sans-serif" font-size="15" fill="#222b36">'
        + "".join(content) + '</g></svg>\n', encoding="utf-8"
    )


def axes(y_label, x_label, ticks, to_y):
    items = [label(LEFT, 18, y_label, "start"), label(RIGHT, BOTTOM + 51, x_label, "end")]
    for value, name in ticks:
        y = to_y(value)
        items.extend((line(LEFT, y, RIGHT, y), label(LEFT - 9, y + 5, name, "end")))
    items.extend((line(LEFT, TOP, LEFT, BOTTOM, "#222b36"),
                  line(LEFT, BOTTOM, RIGHT, BOTTOM, "#222b36")))
    return items


def legend(names):
    result = []
    step = (RIGHT - LEFT) / len(names)
    for i, name in enumerate(names):
        x = LEFT + i * step + 4
        result.extend((line(x, 376, x + 24, 376, COLORS[i], 4),
                       label(x + 32, 381, name, "start")))
    return result


def frequency_histogram(path, alphabet, records):
    percent = lambda value: BOTTOM - value * (BOTTOM - TOP) / 20
    items = axes("Частота, %", "Буква", [(v, str(v)) for v in range(0, 21, 5)], percent)
    cell = (RIGHT - LEFT) / len(alphabet)
    bar = cell * 0.25
    for i, letter in enumerate(alphabet):
        middle = LEFT + cell * (i + 0.5)
        items.append(label(middle, BOTTOM + 22, letter))
        for j, record in enumerate(records):
            x = middle + (j - 1.5) * bar
            y = percent(record["frequencies"][i] * 100)
            items.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar:.2f}" '
                         f'height="{BOTTOM - y:.2f}" fill="{COLORS[j]}"/>')
    chart(path, items + legend(("Открытый текст", "Короткий ключ", "Длинный ключ")))


def line_chart(path, x_values, series, x_label, y_label, ticks, *,
               logarithmic_x=False, logarithmic_y=False, show_legend=True):
    x_scale = log10 if logarithmic_x else float
    y_scale = log10 if logarithmic_y else float
    x_min, x_max = map(x_scale, (x_values[0], x_values[-1]))
    y_min, y_max = map(y_scale, (ticks[0][0], ticks[-1][0]))

    def to_x(value):
        return LEFT + (RIGHT - LEFT) * (x_scale(value) - x_min) / (x_max - x_min)

    def to_y(value):
        return BOTTOM - (BOTTOM - TOP) * (y_scale(value) - y_min) / (y_max - y_min)

    items = axes(y_label, x_label, ticks, to_y)
    for x in x_values:
        items.append(label(to_x(x), BOTTOM + 22, x))
    for i, (name, points) in enumerate(series):
        previous = None
        for x_value, y_value in points:
            if y_value is None:
                previous = None
                continue
            x, y = to_x(x_value), to_y(y_value)
            if previous is not None:
                dash = ("none", "10 5", "3 4", "14 4 3 4", "7 3", "2 4")[i]
                items.append(line(*previous, x, y, COLORS[i], 2.5, dash))
            items.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="3" fill="{COLORS[i]}"/>')
            previous = (x, y)
    chart(path, items + (legend([name for name, _ in series]) if show_legend else []))
