"""Воспроизведение четырёх заданий лабораторной работы № 8."""

import argparse
import csv
import json
from itertools import product
from math import ceil, floor, log10
from pathlib import Path
from random import Random
from statistics import mean
from time import perf_counter

from charts import frequency_histogram, line_chart
from vigenere import (ALPHABETS, analyze, load_frequencies, normalize,
                      shortest_period, statistics, transform)

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "vigenere_students"
VARIANT = 3
LANGUAGE = "en"
CIPHER = "crypto_en_1.txt"
LENGTHS = (3, 5, 10, 15, 20, 30)
VOLUMES = (500, 1000, 5000, 10000, 50000, 100000)
TRIALS = 5
SEED = 15


def read(path):
    return path.read_text(encoding="utf-8-sig")


def save(path, text):
    path.write_text(text, encoding="utf-8")


def save_json(path, data):
    save(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def save_csv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(columns)
        writer.writerows(rows)


def corpus(language):
    text = normalize(read(DATA / f"text_{language}.txt"), ALPHABETS[language])
    if len(text) < max(VOLUMES):
        raise ValueError(f"В учебном тексте {language} меньше {max(VOLUMES)} букв")
    return text


def demonstrate(output):
    control = transform("ATTACKATDAWN", "LEMON", ALPHABETS["en"])
    if control != "LXFOPVEFRNHR" or transform(control, "LEMON", ALPHABETS["en"], -1) != "ATTACKATDAWN":
        raise RuntimeError("Контрольный пример Виженера не пройден")
    output.mkdir(parents=True, exist_ok=True)
    records = []
    for language, short, long in (("ru", "КЛЮЧ", "ИНФОРМАЦИОННАЯЗАЩИТА"),
                                  ("en", "KEY", "INFORMATIONSECURITY")):
        folder = output / language
        folder.mkdir(exist_ok=True)
        alphabet = ALPHABETS[language]
        source = corpus(language)[:max(VOLUMES)]
        language_records = []
        for name, key in (("original", None), ("short", short), ("long", long)):
            text = transform(source, key, alphabet) if key else source
            if key and transform(text, key, alphabet, -1) != source:
                raise RuntimeError(f"Ошибка обратного преобразования для {language}/{name}")
            save(folder / f"{name}.txt", text + "\n")
            language_records.append({"language": language, "name": name, "key": key,
                                     **statistics(text, alphabet)})
        records.extend(language_records)
        save_csv(folder / "frequencies.csv", ("letter", "original", "short", "long"),
                 ((char, *(r["frequencies"][i] for r in language_records))
                  for i, char in enumerate(alphabet)))
        frequency_histogram(folder / "frequencies.svg", alphabet, language_records)
    save_json(output / "statistics.json", {"control": control, "records": records})


def analyze_variant(output):
    alphabet = ALPHABETS[LANGUAGE]
    reference = load_frequencies(DATA / f"freq_{LANGUAGE}.csv", alphabet)
    cipher = read(DATA / CIPHER)
    key, plaintext, result, repeats = analyze(cipher, alphabet, reference, details=True)
    if transform(plaintext, key, alphabet) != normalize(cipher, alphabet):
        raise RuntimeError("Ошибка проверки обратимости")
    result.update(variant=VARIANT, language=LANGUAGE, source=CIPHER)
    output.mkdir(parents=True, exist_ok=True)
    save(output / "key.txt", key + "\n")
    save(output / "decrypted.txt", plaintext + "\n")
    save_json(output / "analysis.json", result)
    save_csv(output / "repeats.csv", ("ngram", "positions", "distances", "gcd"),
             ((gram, " ".join(map(str, positions)), " ".join(map(str, gaps)), common)
              for gram, positions, gaps, common in repeats))
    columns = ("length", "votes", "mean_ic", "eligible", "key", "score")
    save_csv(output / "key_lengths.csv", columns,
             ((row.get(column) for column in columns) for row in result["candidates"]))
    points = [(row["length"], row["mean_ic"]) for row in result["candidates"]]
    domain = range(2, 41)
    labels = (2, 5, 10, 15, 20, 25, 30, 35, 40)
    y_values = [value for _, value in points] + [result["uniform_ic"]]
    low, high = floor(min(y_values) * 100), ceil(max(y_values) * 100)
    line_chart(output / "mean_ic.svg", labels, (
        ("Средний IC", points),
        ("Порог отбора", [(i, result["ic_threshold"]) for i in domain]),
        ("Равномерное распределение", [(i, result["uniform_ic"]) for i in domain]),
    ), "Длина ключа, букв", "Средний IC",
        [(i / 100, f"{i / 100:.2f}".replace(".", ",")) for i in range(low, high + 1)])
    print(f"Вариант {VARIANT}: {CIPHER}, ключ {key}, длина {len(key)}")


def accuracy(expected, actual):
    return sum(a == b for a, b in zip(expected, actual)) / len(expected)


def random_key(rng, alphabet, length, seen):
    while True:
        key = "".join(rng.choices(alphabet, k=length))
        if key not in seen and len(shortest_period(key)) == length:
            seen.add(key)
            return key


def benchmark(output):
    alphabet = ALPHABETS[LANGUAGE]
    source = corpus(LANGUAGE)
    reference = load_frequencies(DATA / f"freq_{LANGUAGE}.csv", alphabet)
    rng = Random(SEED)
    keys = set()
    trials, summary = [], []
    for length, volume in product(LENGTHS, VOLUMES):
        plaintext = source[:volume]
        batch = []
        for trial in range(1, TRIALS + 1):
            key = random_key(rng, alphabet, length, keys)
            cipher = transform(plaintext, key, alphabet)
            start = perf_counter()
            found, decrypted = analyze(cipher, alphabet, reference)
            elapsed_ms = (perf_counter() - start) * 1000
            same_length = len(found) == length
            batch.append({
                "length": length, "volume": volume, "trial": trial,
                "key": key, "found_key": found, "found_length": len(found),
                "correct_length": same_length, "text_accuracy": accuracy(plaintext, decrypted),
                "key_accuracy": accuracy(key, found) if same_length else None,
                "key_exact": key == found, "elapsed_ms": elapsed_ms,
            })
        trials.extend(batch)
        valid = [row["key_accuracy"] for row in batch if row["correct_length"]]
        summary.append({
            "length": length, "volume": volume,
            "correct_length_rate": len(valid) / TRIALS,
            "text_accuracy": mean(row["text_accuracy"] for row in batch),
            "key_accuracy": mean(valid) if valid else None,
            "key_accuracy_trials": len(valid),
            "failed_keys": sum(not row["key_exact"] for row in batch),
            "mean_ms": mean(row["elapsed_ms"] for row in batch),
        })
        print(f"Испытания: L={length:2}, N={volume:6}, верных длин {len(valid)}/{TRIALS}", flush=True)

    output.mkdir(parents=True, exist_ok=True)
    save_json(output / "summary.json", {"seed": SEED, "language": LANGUAGE,
                                      "trials_per_cell": TRIALS, "rows": summary})
    for name, rows in (("summary", summary), ("trials", trials)):
        columns = list(rows[0])
        save_csv(output / f"{name}.csv", columns,
                 ([row[column] for column in columns] for row in rows))
    for name, axis in (("correct_length_rate", "Верные длины, %"),
                       ("text_accuracy", "Точность текста, %"),
                       ("key_accuracy", "Точность ключа, %"),
                       ("mean_ms", "Среднее время, мс")):
        time_plot = name == "mean_ms"
        rows_by_length = [[r for r in summary if r["length"] == length] for length in LENGTHS]
        series = [
            (f"L = {length}", [(r["volume"], r[name] if time_plot or r[name] is None
                              else r[name] * 100) for r in rows])
            for length, rows in zip(LENGTHS, rows_by_length)
        ]
        if time_plot:
            times = [r[name] for r in summary]
            low, high = floor(log10(min(times))), ceil(log10(max(times)))
            ticks = [(10 ** i, f"{10 ** i:g}") for i in range(low, high + 1)]
        else:
            ticks = [(i, str(i)) for i in range(0, 101, 20)]
        line_chart(output / f"{name}.svg", VOLUMES, series, "Объём текста, букв",
                   axis, ticks, logarithmic_x=True, logarithmic_y=time_plot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encrypt", "decrypt"):
        command = sub.add_parser(name)
        command.add_argument("--language", choices=ALPHABETS, required=True)
        command.add_argument("--key", required=True)
        command.add_argument("--input", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    for name in ("all", "demonstrate", "analyze", "benchmark"):
        command = sub.add_parser(name)
        command.add_argument("--output", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    try:
        if args.command in ("encrypt", "decrypt"):
            direction = 1 if args.command == "encrypt" else -1
            save(args.output, transform(read(args.input), args.key,
                                        ALPHABETS[args.language], direction) + "\n")
        if args.command in ("all", "demonstrate"):
            demonstrate(args.output / "demonstration")
        if args.command in ("all", "analyze"):
            analyze_variant(args.output / "variant")
        if args.command in ("all", "benchmark"):
            benchmark(args.output / "benchmark")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
