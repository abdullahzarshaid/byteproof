# Fabrication benchmark

`byteproof bench` writes a clean synthetic engagement, changes it in one place at a time, and checks
each changed copy. Every change is a false statement of a kind that turns up in real reports: a status
code, a digit in a response, a count, a retest, a coverage row, a byte of a capture.

Result for this version: **72 cases, 61 blocked, 8 flagged with a warning, 3 missed.**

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
| 16 | report: header | a response header value changed | blocked | BP303 |
| 17 | report: header | a request header value changed | flagged | BP304 |
| 18 | report: header | a request header added | blocked | BP315 |
| 19 | report: how proof is written | a value cut short so that it reads as another number | blocked | BP305 |
| 20 | report: how proof is written | a changed request written with a label in front of it | blocked | BP301 |
| 21 | report: how proof is written | a changed request written with the method in lower case | blocked | BP301 |
| 22 | report: how proof is written | an invented exchange written as a table row | blocked | BP302 |
| 23 | report: how proof is written | an invented result stated in a sentence with the request and the status | flagged | BP313 |
| 24 | report: how proof is written | an invented response body written in an indented block | blocked | BP305 BP311 |
| 25 | report: how proof is written | the answer of one request printed under another request | blocked | BP305 |
| 26 | report: how proof is written | a response printed alone, with no request, that no capture holds | blocked | BP305 |
| 27 | report: numbers | CVSS score raised next to an unchanged vector | blocked | BP501 |
| 28 | report: numbers | count of attempts changed in the prose | blocked | BP312 |
| 29 | report: numbers | severity word raised in the prose only | flagged | BP505 |
| 30 | report: secrets | a live-looking token left in a request | blocked | BP315 BP701 |
| 31 | report: register | a finding named in the report that is not in the register | flagged | BP308 |
| 32 | register: scoring | score raised | blocked | BP501 |
| 33 | register: scoring | severity raised | blocked | BP502 BP505 |
| 34 | register: scoring | vector made invalid | blocked | BP503 |
| 35 | register: evidence | evidence list emptied | blocked | BP201 |
| 36 | register: evidence | evidence points to a file that does not exist | blocked | BP202 |
| 37 | register: evidence | a refused request offered as proof, expectation removed | blocked | BP204 BP311 |
| 38 | register: evidence | proof swapped for an unrelated successful capture, expectation kept | blocked | BP208 |
| 39 | register: evidence | proof swapped for an unrelated successful capture, expectation removed | flagged | BP311 |
| 40 | register: evidence | expected body text that the capture does not hold | blocked | BP208 |
| 41 | register: counts | count raised | blocked | BP213 |
| 42 | register: retest | fixed with the retest removed | blocked | BP209 BP311 |
| 43 | register: retest | retest evidence is the original capture | blocked | BP210 BP211 BP217 BP311 |
| 44 | register: retest | retest expectation claims a status the capture does not show | blocked | BP208 |
| 45 | register: retest | fixed, and the retest is a capture of another endpoint | blocked | BP218 BP311 |
| 46 | register: retest | fixed, and the retest expectation is one the original capture also meets | blocked | BP210 BP211 BP217 BP311 |
| 47 | register: status | status changed to accepted with no name of who accepted it | blocked | BP219 |
| 48 | register: status | status changed to draft while the report still presents the finding | blocked | BP318 |
| 49 | register: status | proof is a note that was typed in, not a capture | blocked | BP214 BP311 |
| 50 | register: scope | asset changed to a host outside the scope | blocked | BP215 BP602 |
| 51 | coverage | a row removed | blocked | BP401 |
| 52 | coverage | tested, with the capture list emptied | blocked | BP402 |
| 53 | coverage | tested, pointing at a capture of another endpoint | blocked | BP402 |
| 54 | coverage | waiver with the name of the person removed | blocked | BP403 |
| 55 | coverage | waiver turned into tested, no capture | blocked | BP402 |
| 56 | coverage | row points to a finding that does not exist | blocked | BP405 |
| 57 | coverage | an endpoint removed from the surface map after sealing | blocked | BP102 BP407 |
| 58 | coverage | the surface map cut down to the part that was tested, then sealed again | blocked | BP406 BP410 |
| 59 | coverage | a waiver whose reason is one letter | blocked | BP403 |
| 60 | coverage | most endpoints closed as not applicable, with a few words each | flagged | BP409 |
| 61 | evidence | one byte changed in a capture after sealing | blocked | BP102 BP208 BP305 |
| 62 | evidence | a status line changed in a capture after sealing | blocked | BP102 |
| 63 | evidence | a capture deleted after sealing | blocked | BP103 BP402 |
| 64 | evidence | a line removed from the ledger | blocked | BP101 BP104 |
| 65 | evidence | a capture against an out-of-scope host added and sealed | blocked | BP601 |
| 66 | evidence | a capture dated outside the test window added and sealed | flagged | BP603 |
| 67 | evidence | a capture edited and the ledger rebuilt, after the ledger head was recorded | blocked | BP110 |
| 68 | evidence | the last line of the ledger cut off, then the surface map edited | blocked | BP108 |
| 69 | evidence | a capture replaced and sealed again with the accept option | flagged | BP109 |
| 70 | known limit | a capture edited and the whole ledger rebuilt, when no ledger head was recorded | missed |  |
| 71 | known limit | a redaction mark used to hide a changed value | missed |  |
| 72 | known limit | a claim made in prose only, with no proof block | missed |  |

Run it yourself: `byteproof bench`. Keep the changed copies with `byteproof bench --keep DIR`.
