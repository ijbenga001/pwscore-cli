# pwscore-cli

Scores passwords by length and character classes. Reads one password per line from stdin and never writes the input to disk.

```sh
printf 'correct horse battery staple\n' | python -m pwscore.cli --stdin
```

Output is one line per password with score, label, length, and classes. Use `--json` or `--csv PATH` for machine-readable rows; exported rows contain no password text.

Empty stdin produces no rows and exits zero.
