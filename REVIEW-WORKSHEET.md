# Review worksheet

Make a working copy outside the source tree. Fill in the identity section before testing. Keep one worksheet per artifact and deployment configuration. The [auditor guide](AUDITOR-GUIDE.md#trace-the-decisions) maps each row to code and tests.

## Artifact identity

| Field | Reviewed value |
| --- | --- |
| Reviewer, role and date | |
| Scope and exclusions | |
| Package and version | |
| Source commit and source archive SHA-256 | |
| Received npm archive SHA-256 | |
| Rebuilt npm archive SHA-256 and comparison | |
| Lockfile SHA-256, Node and npm versions | |
| Operating system, browser and worker versions | |
| Host revision, platform and SDK resolution | |
| Entry point, keyring ordering and writer and reader locales | |
| Scope lifetime owner and key selection rule | |
| Provider owner and revision policy | |
| Write binding, text BOM and unmarked read settings | |

## Package evidence

Start each row as pending. Record an observation or a reason for exclusion. Use a test name, code symbol, report ID or log reference that another reviewer can follow.

| ID | Decision | Disposition | Evidence or follow-up |
| --- | --- | --- | --- |
| R01 | Key input and ring ownership | Pending | |
| R02 | Object identity and context | Pending | |
| R03 | Metadata ownership and rename | Pending | |
| R04 | Factor request and response handling | Pending | |
| R05 | Ordered file writes and completion | Pending | |
| R06 | File reads, positional binding and formats | Pending | |
| R07 | Record revision and metadata pair | Pending | |
| R08 | Scope closure and in-flight work | Pending | |
| R09 | Unicode and exact bytes | Pending | |
| R10 | Public types, exports and dependencies | Pending | |
| R11 | Attachment counter encoding, key handoff and reader policy | Pending | |

## Integration evidence

A package test cannot fill in the following rows by itself. Identify the deployment, owner and supporting evidence for each result.

| Host observation | Environment and evidence | Disposition |
| --- | --- | --- |
| Authorization when selecting or replacing a ring | | Pending |
| Provider response belongs to the selected request and revision | | Pending |
| Metadata-only reads and writes are authorized | | Pending |
| Storage retries, abandoned uploads and commit ordering | | Pending |
| Revision conflicts, cache invalidation and relock | | Pending |
| Stored samples open after a locale change in the page and worker | | Pending |
| Other supported readers can open new writes | | Pending |
| Page and worker use the intended SDK and polyfills | | Pending |
| Attachment identity, key and IV ownership, zero-based indices and byte-identical retries | | Pending |
| Native recipient and device transfer, where applicable | | Pending |

## Findings and decision

| Reference | Affected ID and scope | Observation and impact | Owner | Recheck evidence |
| --- | --- | --- | --- | --- |
| | | | | |

- Review conclusion and its limits
- Unresolved items and responsible owners
- Next review trigger, such as a format, dependency or authorization change
- Decision maker and date

Keep credentials, decrypted content, key material and factor responses out of this worksheet. Refer to restricted evidence by ID.
