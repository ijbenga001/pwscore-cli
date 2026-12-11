from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from pwscore.cli import main
from pwscore.scoring import classify, score_password


class ClassifyTests(unittest.TestCase):
    def test_detects_all_classes(self) -> None:
        classes = classify('Ab3!')
        self.assertEqual(classes.present(), ('lower', 'upper', 'digit', 'symbol'))
        self.assertEqual(classes.count(), 4)

    def test_empty_password_has_no_classes(self) -> None:
        classes = classify('')
        self.assertEqual(classes.present(), ())
        self.assertEqual(classes.count(), 0)


class ScoreTests(unittest.TestCase):
    def test_long_mixed_password_scores_higher(self) -> None:
        weak = score_password('abc')
        strong = score_password('V7!k#q2Lm@9x')
        self.assertGreater(strong.score, weak.score)
        self.assertGreater(strong.entropy_bits, weak.entropy_bits)

    def test_common_fragment_is_flagged(self) -> None:
        result = score_password('password-123')
        self.assertIn('common fragment', result.notes)

    def test_empty_password_is_labeled(self) -> None:
        result = score_password('')
        self.assertEqual(result.label, 'empty')
        self.assertEqual(result.score, 0)


class CliTests(unittest.TestCase):
    def test_json_lines_do_not_include_password(self) -> None:
        stdin = io.StringIO('Tr0ub4dor&3\n')
        stdout = io.StringIO()
        code = main(['--stdin', '--json'], stdin=stdin, stdout=stdout)
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue().strip())
        self.assertEqual(payload['length'], 11)
        self.assertNotIn('Tr0ub4dor&3', stdout.getvalue())

    def test_empty_stdin_emits_nothing(self) -> None:
        stdin = io.StringIO('')
        stdout = io.StringIO()
        code = main(['--stdin', '--json'], stdin=stdin, stdout=stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stdout.getvalue(), '')

    def test_csv_export_omits_password(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'scores.csv'
            stdin = io.StringIO('correct horse battery staple\n')
            stdout = io.StringIO()
            code = main(['--stdin', '--csv', str(path)], stdin=stdin, stdout=stdout)
            self.assertEqual(code, 0)
            text = path.read_text(encoding='utf-8')
            self.assertNotIn('correct horse battery staple', text)
            rows = list(csv.DictReader(io.StringIO(text)))
            self.assertEqual(rows[0]['length'], '28')

    def test_min_length_skips_short_lines(self) -> None:
        stdin = io.StringIO('abc\nlonger-passphrase\n')
        stdout = io.StringIO()
        main(['--stdin', '--json', '--min-length', '8'], stdin=stdin, stdout=stdout)
        lines = stdout.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])['length'], 17)


if __name__ == '__main__':
    unittest.main()
