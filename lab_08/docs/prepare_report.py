"""Подготовка численных таблиц отчёта из результатов последнего запуска."""

import csv
import json
from pathlib import Path
import sys

DOCS = Path(__file__).resolve().parent
ROOT = DOCS.parent
sys.path.insert(0, str(ROOT))

from main import DATA
from vigenere import ALPHABETS, normalize, transform

RESULTS = ROOT / "results"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fmt(number, digits=3):
    return f"{number:.{digits}f}".replace(".", ",")


def percent(fraction):
    return "н/п" if fraction is None else fmt(fraction * 100, 2)


def main():
    demo = read_json(RESULTS / "demonstration/statistics.json")
    analysis = read_json(RESULTS / "variant/analysis.json")
    benchmark = read_json(RESULTS / "benchmark/summary.json")
    plaintext = (RESULTS / "variant/decrypted.txt").read_text(encoding="utf-8").strip()
    cipher = (DATA / analysis["source"]).read_text(encoding="utf-8")
    alphabet = ALPHABETS[analysis["language"]]
    if transform(plaintext, analysis["key"], alphabet) != normalize(cipher, alphabet):
        raise ValueError("Ключ, восстановленный текст и криптограмма не согласованы")

    with (RESULTS / "variant/repeats.csv").open(encoding="utf-8", newline="") as stream:
        samples = {}
        for repeat in csv.DictReader(stream):
            size = len(repeat["ngram"])
            if (size not in samples and repeat["gcd"] == str(analysis["key_length"])
                    and 2 <= len(repeat["distances"].split()) <= 4):
                samples[size] = list(repeat.values())

    candidates = analysis["candidates"]
    selected = analysis["selected_length"]
    selected_row = next(row for row in candidates if row["length"] == selected)
    peak_row = max(candidates, key=lambda row: row["mean_ic"])
    lengths = set(range(2, selected)) | {row["length"] for row in candidates if row["eligible"]}
    rows = benchmark["rows"]
    data = {
        "control": demo["control"],
        "statistics": [
            [r["language"].upper(), r["key"] or "Открытый текст", str(len(r["key"] or "")) if r["key"] else "—",
             fmt(r["ic"], 6), fmt(r["entropy"], 4)]
            for r in demo["records"]
        ],
        "variant": analysis["variant"],
        "file": analysis["source"],
        "letters": analysis["letters"],
        "overall_ic": fmt(analysis["overall_ic"], 6),
        "uniform_ic": fmt(analysis["uniform_ic"], 6),
        "reference_ic": fmt(analysis["reference_ic"], 6),
        "ic_threshold": fmt(analysis["ic_threshold"], 6),
        "gcd": analysis["gcd"],
        "repeat_counts": [analysis["repeat_counts"][str(n)] for n in (3, 4, 5)],
        "samples": [samples[n] for n in sorted(samples)],
        "candidates": [
            [str(r["length"]), str(r["votes"]), fmt(r["mean_ic"], 6),
             fmt(r["score"], 2) if r["eligible"] else "—"]
            for r in candidates if r["length"] in lengths
        ],
        "selected_ic": fmt(selected_row["mean_ic"], 6),
        "selected_votes": f'{selected_row["votes"]:,}'.replace(",", "\u00a0"),
        "peak_length": peak_row["length"],
        "peak_ic": fmt(peak_row["mean_ic"], 6),
        "key": analysis["key"],
        "key_length": analysis["key_length"],
        "key_groups": [
            [str(i), str(g["size"]), str(g["shift"]), g["letter"], fmt(g["chi_square"], 2)]
            for i, g in enumerate(analysis["groups"], 1)
        ],
        "plaintext_size": len(plaintext),
        "experiments": [
            [str(r["length"]), str(r["volume"]), percent(r["correct_length_rate"]),
             percent(r["text_accuracy"]), percent(r["key_accuracy"]),
             str(r["key_accuracy_trials"]), str(r["failed_keys"]), fmt(r["mean_ms"], 2)]
            for r in rows
        ],
        "trials": len(rows) * benchmark["trials_per_cell"],
        "failed_keys": sum(r["failed_keys"] for r in rows),
        "short_time": [fmt(f(r["mean_ms"] for r in rows if r["volume"] == 500), 2)
                       for f in (min, max)],
        "long_time": [fmt(f(r["mean_ms"] for r in rows if r["volume"] == 100000), 2)
                      for f in (min, max)],
    }
    (DOCS / "report-data.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (DOCS / "results.txt").write_text(
        f'Контрольный пример: ATTACKATDAWN / LEMON → {data["control"]}\n'
        f'Вариант {data["variant"]}: {data["file"]}, {data["letters"]} букв\n'
        f'Общий НОД расстояний: {data["gcd"]}\n'
        f'Ключ: {data["key"]}, минимальный период {data["key_length"]}\n'
        f'Средний IC групп выбранного периода: {data["selected_ic"]}\n'
        f'Испытаний: {data["trials"]}, неудач полного восстановления ключа: {data["failed_keys"]}\n'
        'Все измерения: results/benchmark/trials.csv\n',
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
