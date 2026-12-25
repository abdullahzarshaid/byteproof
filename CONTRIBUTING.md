# Contributing

Bug reports with a small failing input are the most useful contribution. A false alarm is a bug.

- Use invented data only. Never attach a capture, a report or a host name from a real assessment.
- Every change to a check comes with a test in `tests/test_byteproof.py`.
- The standard library is the only dependency of the core. PDF reading is the one optional extra.
- A new rule gets an identifier, a title in `rules.py`, an explanation in `EXPLAIN`, and a test.
  Then run `python tools/make_docs.py`.

```bash
python -m unittest discover -s tests
```
