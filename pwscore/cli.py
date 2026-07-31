from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import TextIO

from pwscore.model import ScoreResult
from pwscore.scoring import score_password

CSV_FIELDS = ('index', 'length', 'classes', 'score', 'label', 'entropy_bits')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='pwscore',
        description='Score passwords from stdin without storing them.',
    )
    parser.add_argument('--stdin', action='store_true', help='read one password per line')
    parser.add_argument('--json', action='store_true', help='write JSON lines')
    parser.add_argument('--csv', type=Path, metavar='PATH', help='export score rows to CSV')
    parser.add_argument('--min-length', type=int, default=1, metavar='N', help='skip shorter lines')
    parser.add_argument('--version', action='version', version='pwscore 0.1.0')
    return parser


def _row(index: int, result: ScoreResult) -> dict[str, object]:
    return result.to_row(index)


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def _format_text(row: dict[str, object]) -> str:
    index = row['index']
    score = row['score']
    label = row['label']
    length = row['length']
    classes = row['classes']
    return f'{index:>3}  score={score:>3}  label={label:<9}  length={length:>2}  classes={classes}\n'


def run(
    stream: TextIO,
    stdout: TextIO,
    *,
    json_lines: bool,
    csv_path: Path | None,
    min_length: int,
) -> int:
    rows: list[dict[str, object]] = []
    for raw in stream:
        password = raw.rstrip('\n\r')
        if len(password) < min_length:
            continue
        result = score_password(password)
        row = _row(len(rows) + 1, result)
        rows.append(row)
        if json_lines:
            stdout.write(json.dumps(row, sort_keys=True) + '\n')
        else:
            stdout.write(_format_text(row))
    if csv_path is not None:
        _write_csv(csv_path, rows)
        if not json_lines:
            stdout.write(f'wrote {len(rows)} rows to {csv_path}\n')
    return 0


def main(
    argv: list[str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.stdin:
        parser.error('--stdin is required')
    return run(
        stdin if stdin is not None else sys.stdin,
        stdout if stdout is not None else sys.stdout,
        json_lines=args.json,
        csv_path=args.csv,
        min_length=args.min_length,
    )


if __name__ == '__main__':
    raise SystemExit(main())
