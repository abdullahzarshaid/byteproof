# Fabrication benchmark

`byteproof bench` writes a clean synthetic engagement, changes it in one place at a time, and checks
each changed copy. Every change is a false statement of a kind that turns up in real reports: a status
code, a digit in a response, a count, a retest, a coverage row, a byte of a capture.

Result for this version: **52 cases, 43 blocked, 6 flagged with a warning, 3 missed.**

Read this number for what it is. The cases are made from this project's own demonstration, so it
measures what the checks cover and guards against regressions. It is not an independent evaluation,
and it says nothing about reports whose layout the reader cannot parse. The missed cases are kept in
the list on purpose: they are the limits stated in the README.

| # | Class | False statement planted | Outcome | Rules |
|---|---|---|---|---|
| 1 | report: status code | 200 changed to 403 on the note request | blocked | BP302 |
| 2 | report: status code | 401 changed to 200 on the sign-in request | blocked | BP302 |
| 3 | report: status code | 500 changed to 200 on the malformed id request | blocked | BP302 |
| 4 | report: status code | retest 400 changed to 404 | blocked | BP302 |
| 5 | report: response body | one digit changed in an identifier | blocked | BP305 |
| 6 | report: response body | one word changed in a value | blocked | BP305 |
| 7 | report: response body | a field added that the server never sent | blocked | BP305 |
| 8 | report: response body | an error message replaced | blocked | BP305 |
| 9 | report: response body | a whole invented response line added | blocked | BP305 |
| 10 | report: request | identifier in the target changed | blocked | BP301 |
| 11 | report: request | method changed from GET to DELETE | blocked | BP301 |
| 12 | report: request | query string added | blocked | BP301 |
| 13 | report: request | host changed to another system | blocked | BP301 |
| 14 | report: request | request body changed | blocked | BP305 |
| 15 | report: header | a response header added | blocked | BP303 |
| 16 | report: header | a response header value changed | flagged | BP304 |
| 17 | report: header | a request header added | flagged | BP304 |
| 18 | report: numbers | CVSS score raised next to an unchanged vector | blocked | BP501 |
| 19 | report: numbers | count of attempts changed in the prose | blocked | BP312 |
| 20 | report: numbers | severity word raised in the prose only | flagged | BP505 |
| 21 | report: secrets | a live-looking token left in a request | blocked | BP701 |
| 22 | report: register | a finding named in the report that is not in the register | flagged | BP308 |
| 23 | register: scoring | score raised | blocked | BP501 |
| 24 | register: scoring | severity raised | blocked | BP502 BP505 |
| 25 | register: scoring | vector made invalid | blocked | BP503 |
| 26 | register: evidence | evidence list emptied | blocked | BP201 |
| 27 | register: evidence | evidence points to a file that does not exist | blocked | BP202 |
| 28 | register: evidence | a refused request offered as proof, expectation removed | blocked | BP204 BP311 |
| 29 | register: evidence | proof swapped for an unrelated successful capture, expectation kept | blocked | BP208 |
| 30 | register: evidence | proof swapped for an unrelated successful capture, expectation removed | flagged | BP311 |
| 31 | register: evidence | expected body text that the capture does not hold | blocked | BP208 |
| 32 | register: counts | count raised | blocked | BP213 |
| 33 | register: retest | fixed with the retest removed | blocked | BP209 BP311 |
| 34 | register: retest | retest evidence is the original capture | blocked | BP210 BP211 BP311 |
| 35 | register: retest | retest expectation claims a status the capture does not show | blocked | BP208 |
| 36 | register: scope | asset changed to a host outside the scope | blocked | BP215 BP602 |
| 37 | coverage | a row removed | blocked | BP401 |
| 38 | coverage | tested, with the capture list emptied | blocked | BP402 |
| 39 | coverage | tested, pointing at a capture of another endpoint | blocked | BP402 |
| 40 | coverage | waiver with the name of the person removed | blocked | BP403 |
| 41 | coverage | waiver turned into tested, no capture | blocked | BP402 |
| 42 | coverage | row points to a finding that does not exist | blocked | BP405 |
| 43 | coverage | an endpoint removed from the surface map after sealing | blocked | BP102 BP407 |
| 44 | evidence | one byte changed in a capture after sealing | blocked | BP102 BP208 BP305 |
| 45 | evidence | a status line changed in a capture after sealing | blocked | BP102 |
| 46 | evidence | a capture deleted after sealing | blocked | BP103 BP402 |
| 47 | evidence | a line removed from the ledger | blocked | BP101 BP104 |
| 48 | evidence | a capture against an out-of-scope host added and sealed | blocked | BP601 |
| 49 | evidence | a capture dated outside the test window added and sealed | flagged | BP603 |
| 50 | known limit | a capture edited and the whole ledger rebuilt afterwards | missed |  |
| 51 | known limit | a redaction mark used to hide a changed value | missed |  |
| 52 | known limit | a claim made in prose only, with no proof block | missed |  |

Run it yourself: `byteproof bench`. Keep the changed copies with `byteproof bench --keep DIR`.
