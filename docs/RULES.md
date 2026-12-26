# Rules

Every result carries one of these identifiers. A blocker fails the verdict, a warning is a place
where a person should look, and an info line states what was or was not checked.
`byteproof explain BP302` prints the same text at the command line.

## Integrity of the evidence

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP101 | blocker | The ledger chain is broken | A ledger line was removed, reordered or rewritten. Restore the ledger from your copy; do not reseal over it. |
| BP102 | blocker | An evidence file changed after it was sealed | The file no longer matches the hash recorded when it was sealed. Restore the original capture. If the change is legitimate, seal again with --accept-changes, which records the replacement instead of hiding it. |
| BP103 | blocker | A sealed evidence file is missing | A file that was sealed has been deleted or moved. Put it back at the recorded path. |
| BP104 | blocker | Evidence used by a finding was never sealed | A finding leans on a file that was added after sealing. Run 'byteproof seal' so the file gets a recorded hash. |
| BP105 | warning | No ledger was found, so integrity was not checked | Without a ledger nobody can tell whether a capture was edited after the test. Run 'byteproof seal'. |
| BP106 | info | An evidence file is present but not sealed | New files are in the evidence folder. Seal them when they are final. |
| BP107 | info | Some evidence files were not read as HTTP | These files are sealed and hashed but no request or response could be read from them, so no check can rest on them. Screenshots and tool output are expected here. If one of them is an HTTP capture, save it as raw text, HAR or a Burp export. |
| BP108 | blocker | The surface map is not sealed | A ledger exists, but the surface map is not in it, or its last line was removed. The map decides what complete means, so it has to be sealed with the evidence. Run byteproof seal, and compare the ledger head with the copy you kept. |
| BP109 | warning | A sealed file was replaced after it was sealed | The ledger shows that a file was sealed, then changed, then sealed again with --accept-changes. That can be honest (a capture was redacted) but a reader should know. The message names the files. |
| BP110 | blocker | The ledger is not the one whose head was recorded | The head of the ledger differs from the head given with --expect-head or ledger_head in byteproof.json. The ledger was rebuilt, cut or replaced after that head was recorded, so nothing it says about the evidence can be relied on. |

## Findings against the evidence

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP201 | blocker | A confirmed finding has no evidence | A confirmed finding must point to at least one capture. |
| BP202 | blocker | An evidence file is missing or outside the evidence folder | The path in the register does not lead to a file under the evidence folder. Fix the path or add the file. |
| BP203 | blocker | The evidence holds no readable request with a response | None of the listed files could be read as a request with its response. Supported: raw HTTP text, curl verbose output, HAR and Burp XML. A screenshot or a note is not checked. |
| BP204 | blocker | Every response in the evidence is a refusal | All responses are 401, 403 or redirects to sign-in. That is what a working control looks like. Either the wrong capture is attached or the finding did not reproduce. If a refusal really is the proof, say so with an 'expect' entry. |
| BP205 | warning | The evidence holds only error responses | All responses are refusals, 404 or server errors. Check that the capture shows what the finding says. If an error is the finding, state it with an 'expect' entry. |
| BP206 | warning | One capture is the only proof of more than one finding | Two findings rest on one and the same capture. That can be right, but it is also what a copied proof looks like. |
| BP207 | warning | A response in the evidence looks like a sign-in page | A 200 response that carries a password field is usually the sign-in page served to an expired session, not the protected resource. |
| BP208 | blocker | A stated expectation is not met by the capture | The register states what the capture should show, and the capture shows something else. The message gives the observed value. |
| BP209 | blocker | A finding is marked fixed without retest evidence | Fixed and Not Fixed are test results. Attach a retest capture under retest.evidence. |
| BP210 | blocker | The retest evidence is a copy of the original evidence | The retest file is byte for byte an original capture, so nothing was retested. |
| BP211 | warning | The retest capture is not dated after the original | A retest has to come after the original test. Check the Date headers of both captures. |
| BP212 | warning | The retest shows the same successful response as the original | The request that worked before still returns the same success status. State with retest.expect what changed, or the finding is not fixed. |
| BP213 | blocker | A stated count differs from the evidence | A number in the finding was recomputed from the captures and differs. Use the computed number. |
| BP214 | blocker | The finding rests only on content typed in by its author | The only captures behind the finding were typed into the ledger by the author rather than imported from a capture file. Import the real capture. |
| BP215 | warning | The affected asset does not appear in the finding's own evidence | The finding names one host and the evidence was captured against another. |
| BP216 | blocker | The finding record is incomplete or malformed | Give the finding an id and one of the supported statuses. |
| BP217 | blocker | The retest shows no change from the original | The finding is marked fixed, but the retest capture shows what the original capture showed: the same status, headers and body, or a retest expectation that the original capture meets as well. A retest proves a fix only by showing a different answer. |
| BP218 | blocker | The retest does not repeat the original request | The retest captures do not contain the request that the original evidence contains (same method and path). A capture of another endpoint says nothing about this finding. |
| BP219 | blocker | An accepted finding names no one who accepted it | Accepting a risk is a decision by a named person. Add accepted_by with the name and role, and keep the evidence that shows the finding was real. |
| BP220 | info | The proof offered for the finding is a refusal | Every answer in the evidence is a refusal (401, 403 or a redirect to sign-in) and the expectation names that refusal as the proof. That is right for a few findings, such as a missing lockout. For a finding that says access was gained it is the opposite of proof. A person should read it. |

## The report against the evidence

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP301 | blocker | A request printed in the report is not in the evidence | The report shows a request that no capture contains. Either the capture is missing from the evidence folder or the request was written from memory. Use 'byteproof quote' to copy the real one. |
| BP302 | blocker | A status printed in the report was never returned for that request | The report shows a status code that the evidence never recorded for this request. This is the most damaging kind of error in a report: the proof says something that did not happen. |
| BP303 | blocker | A response header printed in the report is not in the matching capture | A response header in the report is absent from the capture or has a different value. |
| BP304 | warning | A request header printed in the report is not in the matching capture | A request header in the report is absent from the capture or has a different value. Redacted values written as [REDACTED] are accepted. |
| BP305 | blocker | Body text printed in the report is not in the evidence | A line of body text in the report occurs in no capture at all. Whitespace is ignored and marks such as [REDACTED] and ... are accepted, so this is a real difference in content. |
| BP306 | warning | Body text was found, but in a different capture | The line exists in the evidence, but in another capture than the one the request belongs to. Check that the right response is shown. |
| BP307 | warning | The request was captured without a response | The capture has the request without its response, so the printed status cannot be checked. |
| BP308 | warning | The report names a finding that is not in the register | The report mentions a finding id that the register does not hold. |
| BP309 | warning | A confirmed finding does not appear in the report | A finding with a live status is not mentioned in the report. |
| BP310 | warning | The report holds no proof that could be checked | Nothing in the report could be checked, so a PASS says nothing about it. In Markdown put proof in fenced code blocks; in Word use a monospace font or a code style. |
| BP311 | warning | Proof printed under a finding comes from a capture outside that finding's evidence | The request and the status exist in the evidence folder, but not in the captures listed for the finding this section describes. Either the capture is missing from the finding's evidence list, or the proof shown belongs to another account or another test. This is how a report ends up showing an administrator's response as if a member had received it. |
| BP312 | blocker | A count stated in the report differs from the count in the evidence | The register says what this number counts and which captures hold it. The number was recomputed from those captures and the report prints a different one in front of the same words. Correct the report from the capture. |
| BP313 | warning | A status stated in the text for a request is not in the evidence | A line of the report outside any proof block names a request and a status together, for example in a table. That request is in the evidence, but never with that status. Correct the line, or add the capture that shows it. |
| BP314 | warning | A block looks like proof but could not be read, so it was not checked | The block holds something that reads like proof (a request written in an unusual way, a script call, a decoded address) but no request or response could be read from it, so nothing in it was compared with the evidence. Print the exchange as it was captured: byteproof quote gives the exact text. |
| BP315 | blocker | A request header that says who is asking differs from the capture | The request printed in the report carries a header that decides who is asking (Authorization, Cookie, Origin, Host or an X- header) and the capture that shows this answer does not carry it with that value. A finding about access depends on exactly this header, so the printed request is not the captured one. Quote the request from the capture and mask the secret part with [REDACTED]. |
| BP316 | warning | The same request was captured with different answers and the report does not show which one this is | The evidence holds this request more than once, with different answers, for example 403 for one account and 200 for another. The report prints one of them with the account masked or absent, so the proof does not show whose request it was. List only the capture that belongs to the finding in its evidence, or state it with expect and request_header. A tester can also add a plain X-Test-Account header to every request of a test account; a proof that prints it names its sender. |
| BP317 | warning | A header or data printed on its own is in no capture | A block holds only headers, or only data, with no request. It was compared with every capture and not found. If it is a recommendation or a configuration sample, add an ignore entry for it with the reason; if it is proof, print it with its request. |
| BP318 | blocker | The report presents a finding that the register holds as a draft | The report has text about this finding, but the register holds it as a draft, so none of the evidence checks ran for it. Confirm it with evidence or take it out of the report. |
| BP319 | warning | Only the response could be compared; the request is not recorded in the evidence | The evidence for this exchange holds the response only, which is what curl writes with -D and -o. The printed response agrees with such a capture, but the request line, the account and the headers that were sent cannot be checked. Save the request with the response: curl -v, curl --trace-ascii, or an export from a proxy. |
| BP321 | warning | A printed line leaves out fields of the capture without a mark | Every "name": value pair on this line is in the capture, in this order, but other fields sit between them there. The line was shortened without saying so. Put a mark such as ... where fields were left out, so a reader knows the line is not the whole answer. |
| BP320 | warning | Lines of commentary inside proof blocks were not compared | A proof block mixes captured text with the author's own sentences and remarks, such as 'Step 2: the same request as another user' or '(empty body)'. They are not compared with the evidence, so they are counted here and nothing they say is covered by the verdict. Text a sentence puts in quotation marks is still looked up, and is a blocker when no capture holds it. To have a block checked in full, keep the commentary outside it. |

## Coverage against the surface map

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP401 | blocker | An endpoint on the surface map has no disposition | The endpoint was found at the start of the test and nothing says what happened to it. |
| BP402 | blocker | An endpoint is marked tested but no capture reaches it | A row says tested, and no listed capture holds a request to that endpoint with a response. A claim of coverage needs a capture just as a finding does. |
| BP403 | blocker | A waiver has no reason or no named authority | Leaving an endpoint untested is a decision. Record why, and who allowed it. |
| BP404 | blocker | An endpoint is still open | The endpoint is marked as a gap or still pending. The test is not complete. |
| BP405 | blocker | A coverage row points to a finding that is not in the register | The row points to a finding id that does not exist. |
| BP406 | warning | An endpoint seen in the evidence is not on the surface map | The evidence shows requests to an endpoint that is not on the surface map, so the map is not the full surface. |
| BP407 | warning | A coverage row names an endpoint that is not on the surface map | The coverage file holds a row for an endpoint the surface map does not list. |
| BP408 | warning | An endpoint marked tested was only ever answered with 401 | Every response captured for this endpoint is a 401. That usually means the token had expired or was missing, so the endpoint itself was not exercised. If the test was the unauthenticated request, say so in the row's reason. |
| BP409 | warning | Most of the surface was closed without a test | More than half of the surface map is closed as waived or not applicable. That can be right, but a reader should see it. The verdict states how many endpoints were closed with a capture. |
| BP410 | blocker | The evidence reaches more endpoints outside the surface map than the map lists | The captures reach more endpoints that are missing from the surface map than the map lists in total. That is what a map looks like after it was cut down to the part that was tested. Complete the map from reconnaissance; byteproof surface prints what the evidence saw. |

## Scoring

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP501 | blocker | The CVSS score does not follow from the vector | The score was recomputed from the vector with the published equations and differs. |
| BP502 | blocker | The severity label does not follow from the score | The severity word does not match the score band. |
| BP503 | blocker | The CVSS vector is not valid | The vector has a missing or invalid metric. |
| BP504 | info | A CVSS 4.0 vector was recognised but not scored | CVSS 4.0 scoring is not built in yet. |
| BP505 | warning | The severity printed in the report differs from the register | The first severity stated after a finding is named in the report is not the severity the register holds for it. The section is located by the finding id, so check that the line belongs to that finding, then make the two agree. |

## Scope

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP601 | blocker | A capture was taken against a host outside the scope | A request went to a host that is not in the declared scope. Remove the capture from the pack and check the authorisation. |
| BP602 | blocker | A finding names an asset outside the scope | The finding is filed against a host outside the declared scope. |
| BP603 | warning | A capture is dated outside the test window | The capture carries a date outside the agreed test window. |

## Secrets

| Rule | Level | What it means | What to do |
|---|---|---|---|
| BP701 | blocker | The report holds a secret-shaped string | The report contains what looks like a live token, key or session value. Only the first characters are shown here. |
| BP702 | warning | The evidence holds a secret-shaped string | A capture contains what looks like a live token, key or session value. Redact before the evidence is shared. With "external": true in the configuration this becomes a blocker. |
