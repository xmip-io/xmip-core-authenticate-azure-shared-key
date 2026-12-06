# xmip-core-authenticate-azure-shared-key

Authenticate by Azure Storage Shared Key, both sides: a request a Location sends signed with the account key a Party holds, and a far end's signed request read into a claim the gates check. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

The string to sign is the one Azure documents for version 2009-09-19 and later, line by line:

1. the verb;
2. eleven standard headers, in a fixed order;
3. every `x-ms-` header, canonicalized;
4. the resource, with its query parameters one per line.

It is signed by HMAC-SHA256 under the account key.

- **Outward**, `SharedKeyPresenter` presents an `azure-shared-key` identity in HTTP's `Authorization: SharedKey` (ADR-0019 clause 3). Its value is the account. Its secret is the account key, base64 as the portal shows it.
- **Inward**, `SharedKeyInward` reads a far end's request into a claim. That claim carries the string to sign, computed from the request itself, and the client's signature. `SharedKeyAuthenticator` checks it against the key it holds for the account, in constant time.

A transport hands the request to both sides as one challenge (`net::http::signing`): an empty scope line, then the head as it travels. The head carries `x-ms-date` and `x-ms-version`, which the technology writes.

Shared Key signs a body's length and never its bytes. A Message is therefore signed before its first byte is read, and only TLS keeps its content from being altered on the way.

The module declares its own mechanism, `azure-shared-key`, a shared secret that authenticates at the transport (`mechanism()`). It is the mechanism's computation in its own module (the owner, 2026-12-04: *Each authentication should be in its module aka repo*). A transport keeps only what frames the signed request, and links no mechanism (ADR-0068).

`xmip-service` links the presenter, behind `authenticate-azure-shared-key`, which the Azure Blob transport brings. The inward side serves the tests' far ends alone (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
