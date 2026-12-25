# Examples

Everything here is invented. The host names are reserved example names.

## quick

A report with two unsupported statements and the two captures it should have been written from.

```bash
byteproof report examples/quick/report.md -e examples/quick/evidence
```

Expected: `FAIL`, with BP302 (the report prints 200 where the capture shows 403) and BP305 (the
report prints a field the server never sent). The exit code is 1.

## The full demonstration

```bash
byteproof demo
```

This writes `byteproof-demo/1-with-defects` and `byteproof-demo/2-clean` and checks both. The
first fails on ten different rules; the second passes with one warning, because the raw captures
still hold a token. Open the two folders side by side to see what changed.

Then change one byte in a capture under `byteproof-demo/2-clean/evidence` and run
`byteproof check byteproof-demo/2-clean` again.
