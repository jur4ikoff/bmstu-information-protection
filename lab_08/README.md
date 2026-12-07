# Лабораторная работа № 8. Криптоанализ шифра Виженера

Для номера 15 по списку принят вариант **№ 3** (`crypto_en_1.txt`) по
циклической нумерации `1 + (15 - 1) % 4`. В условии перечислены четыре
криптограммы. Индивидуальный анализ представлен для одной криптограммы,
опыты с коротким и длинным ключами выполнены на обоих языках.

[Отчёт PDF](docs/report.pdf) · [Найденный ключ](results/variant/key.txt) ·
[Расшифрованный текст](results/variant/decrypted.txt)

## Запуск

Программа работает на Python 3.10+ без сторонних пакетов. Команды
выполняются из корня репозитория.

```sh
python3 lab_08/main.py all
python3 lab_08/docs/prepare_report.py
typst compile --no-pdf-tags --root lab_08 lab_08/docs/report.typ
```

Команда `all` выполняет `demonstrate`, `analyze` и `benchmark`. Их также
можно запускать по отдельности. Параметр `--output` задаёт базовый каталог
результатов, по умолчанию `lab_08/results`. Сборка отчёта читает данные из
каталога по умолчанию.

Для отдельного шифрования и расшифрования доступны команды

```sh
python3 lab_08/main.py encrypt --language ru --key КЛЮЧ --input lab_08/vigenere_students/text_ru.txt --output /tmp/lab08-cipher.txt
python3 lab_08/main.py decrypt --language ru --key КЛЮЧ --input /tmp/lab08-cipher.txt --output /tmp/lab08-plain.txt
```

В выходных файлах буквы записываются в верхнем регистре, символы вне
выбранного алфавита удаляются. Русский алфавит включает Ё.

## Результаты

- [Статистики и контрольный пример](results/demonstration/statistics.json).
  По каждому языку сохранены исходный текст из 100 000 букв, две
  криптограммы, частоты и гистограмма.
- [Гипотезы длины ключа](results/variant/key_lengths.csv),
  [повторы Казиски](results/variant/repeats.csv) и
  [график среднего IC](results/variant/mean_ic.svg). В
  [analysis.json](results/variant/analysis.json) приведены также оценки χ²
  для всех сдвигов каждой группы выбранного периода.
- [Сводка 36 комбинаций](results/benchmark/summary.csv) и
  [данные 180 испытаний](results/benchmark/trials.csv). В
  `results/benchmark/` сохранены графики точности и времени. Пустое поле
  точности ключа означает, что периоды различаются или в группе сводки
  нет испытаний с совпавшими периодами. Время измеряется в миллисекундах
  и может меняться при повторном запуске.
