"""Шифр Виженера и статистический анализ нормализованных криптограмм."""

from collections import Counter, defaultdict
from csv import DictReader
from math import gcd, isfinite, log, log1p, log2

ALPHABETS = {
    "ru": "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ",
    "en": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
}


def normalize(text, alphabet):
    allowed = set(alphabet)
    return "".join(char for char in text.upper() if char in allowed)


def transform(text, key, alphabet, direction=1):
    """Направление +1 шифрует, −1 расшифровывает."""
    indices = {char: i for i, char in enumerate(alphabet)}
    allowed = set(alphabet + alphabet.lower())
    if not key or any(char not in allowed for char in key):
        raise ValueError("Ключ должен состоять из букв выбранного алфавита")
    shifts = [indices[char] for char in key.upper()]
    size = len(alphabet)
    return "".join(
        alphabet[(indices[char] + direction * shifts[i % len(shifts)]) % size]
        for i, char in enumerate(normalize(text, alphabet))
    )


def shortest_period(key):
    for length in range(1, len(key) + 1):
        if len(key) % length == 0 and key == key[:length] * (len(key) // length):
            return key[:length]
    return key


def load_frequencies(path, alphabet):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        weights = {
            row["letter"]: float(row["probability"])
            for row in DictReader(stream, delimiter=";")
        }
    if set(weights) != set(alphabet) or any(
        not isfinite(value) or value < 0 for value in weights.values()
    ):
        raise ValueError(f"Некорректная таблица частот: {path}")
    positive = min((value for value in weights.values() if value > 0), default=1.0)
    smoothed = [weights[char] or positive / 2 for char in alphabet]
    total = sum(smoothed)
    return [value / total for value in smoothed]


def index_of_coincidence(counts, n):
    return sum(count * (count - 1) for count in counts) / (n * (n - 1))


def statistics(text, alphabet):
    counts = Counter(text)
    frequencies = [counts[char] / len(text) for char in alphabet]
    return {
        "letters": len(text),
        "ic": index_of_coincidence(counts.values(), len(text)),
        "entropy": -sum(p * log2(p) for p in frequencies if p),
        "frequencies": frequencies,
    }


def kasiski(letters, limit, details=False):
    """Позиции отсчитываются от нуля по нормализованной криптограмме."""
    distances = Counter()
    repeat_counts = {}
    repeats = []
    for size in (3, 4, 5):
        positions = defaultdict(list)
        for i in range(len(letters) - size + 1):
            positions[letters[i:i + size]].append(i)
        repeat_counts[size] = 0
        for gram, occurrences in positions.items():
            if len(occurrences) < 2:
                continue
            gaps = [b - a for a, b in zip(occurrences, occurrences[1:])]
            distances.update(gaps)
            repeat_counts[size] += 1
            if details:
                repeats.append((gram, occurrences, gaps, gcd(*gaps)))
    votes = dict.fromkeys(range(2, limit + 1), 0)
    for distance, count in distances.items():
        for divisor in range(2, min(distance, limit) + 1):
            if distance % divisor == 0:
                votes[divisor] += count
    return votes, gcd(*distances), repeat_counts, repeats


def recover_key(groups, alphabet, reference):
    """Для каждой группы вычисляет χ² всех возможных циклических сдвигов."""
    size = len(alphabet)
    key = []
    shifts = []
    likelihood = 0.0
    logs = [log(value) for value in reference]
    for counts in groups:
        n = sum(counts)
        expected = [n * p for p in reference]
        scores = [
            sum((observed - mean) ** 2 / mean for observed, mean in
                zip(counts[shift:] + counts[:shift], expected))
            for shift in range(size)
        ]
        shift = min(range(size), key=scores.__getitem__)
        key.append(alphabet[shift])
        likelihood += sum(count * p for count, p in
                          zip(counts[shift:] + counts[:shift], logs))
        shifts.append({"size": n, "shift": shift, "letter": alphabet[shift],
                       "chi_square": scores[shift], "scores": scores})
    return "".join(key), shifts, likelihood


def analyze(text, alphabet, reference, details=False):
    letters = normalize(text, alphabet)
    if len(letters) < 4:
        raise ValueError("Для поиска периода нужны хотя бы четыре буквы")
    limit = min(40, len(letters) // 2)
    votes, common_gcd, repeat_counts, repeats = kasiski(letters, limit, details)
    indices = {char: i for i, char in enumerate(alphabet)}
    values = bytes(indices[char] for char in letters)
    candidates = []
    group_counts = {}
    for length in sorted(votes, key=lambda length: (-votes[length], length)):
        groups = [Counter(values[i::length]) for i in range(length)]
        mean_ic = sum(index_of_coincidence(group.values(), group.total())
                      for group in groups) / length
        candidates.append({"length": length, "votes": votes[length], "mean_ic": mean_ic})
        group_counts[length] = [[group[i] for i in range(len(alphabet))] for group in groups]

    uniform = 1 / len(alphabet)
    peak_ic = max(row["mean_ic"] for row in candidates)
    threshold = uniform + max(0, peak_ic - uniform) / 2
    for row in candidates:
        length = row["length"]
        row["eligible"] = row["mean_ic"] >= threshold or peak_ic < uniform
        if row["eligible"]:
            key, _, likelihood = recover_key(group_counts[length], alphabet, reference)
            row["key"] = key
            row["score"] = (-2 * likelihood + 2 * length * log(len(alphabet))
                            - 2 * log1p(row["votes"]))

    # Штраф за длину различает гипотезы с одинаковой расшифровкой.
    best = min((row for row in candidates if row["eligible"]),
               key=lambda row: (row["score"], row["length"], -row["votes"]))
    key = shortest_period(best["key"])
    plaintext = transform(letters, key, alphabet, direction=-1)
    if not details:
        return key, plaintext

    groups = [Counter(values[i::len(key)]) for i in range(len(key))]
    counts = [[group[i] for i in range(len(alphabet))] for group in groups]
    _, shifts, _ = recover_key(counts, alphabet, reference)
    result = {
        "letters": len(letters),
        "overall_ic": index_of_coincidence(Counter(values).values(), len(values)),
        "uniform_ic": uniform,
        "reference_ic": sum(p * p for p in reference),
        "ic_threshold": threshold,
        "gcd": common_gcd,
        "repeat_counts": repeat_counts,
        "candidates": sorted(candidates, key=lambda row: row["length"]),
        "selected_length": best["length"],
        "key": key,
        "key_length": len(key),
        "groups": shifts,
    }
    return key, plaintext, result, repeats
