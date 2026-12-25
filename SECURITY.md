# Security

ByteProof reads files that may come from an untrusted source: captures, reports and exports.
It makes no network request, runs no content it reads, and refuses XML that declares entities.

If you find a way to make it read or write outside the engagement folder, execute content, or
report PASS for an input that should fail, please report it privately through GitHub's
"Report a vulnerability" button on this repository. Please do not open a public issue for it.

Supported version: the latest release.
