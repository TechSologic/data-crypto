# Contributing

Start with [the design](ARCHITECTURE.md), [storage formats](FORMAT.md) and [the review map](AUDITOR-GUIDE.md#trace-the-decisions). Keep the public service usable by a browser page or a dedicated worker. Host credentials, storage and application policy belong in the integrating application.

## First run

Use a clean source checkout with Node 22.12 or later. The CI matrix uses Node 22 and 24. Work from the package root.

```sh
npm ci --ignore-scripts
npm run test:release
npm test
npm run check:package
```

`npm run test:release` checks the tag, repository and publication rules. `npm test` builds TypeScript, checks public usage and runs the test files. The package check builds the archive and repeats the contract and runtime tests in a temporary consumer. It checks the guides included in the archive and compiles the TypeScript blocks in those guides. See [release checks](RELEASING.md).

## Choose a change boundary

| Change | Start here | Evidence to include |
| --- | --- | --- |
| A public operation or result | [Public interface](src/types.ts), [service binding](src/service.ts) | Typed use and rejected misuse in `test/api.ts`. Exercise the result through the installed package. |
| Key input, lifetime or cancellation | [Factory](src/index.ts), [codec](src/codec.ts), [result handling](src/internal.ts) | Show which scope closes, what happens to pending work and whether an independent operation can continue. |
| Text, metadata or record representation | [Codec](src/codec.ts), [metadata](src/metadata.ts), [records](src/records.ts) | Use fixed reader samples, new round trips and host interoperability checks. Preserve pairing of record bodies and metadata. |
| File representation or transfer state | [Files](src/files.ts), [header](src/header.ts) | Check empty files, complete and final parts, nonzero indices, cancellation, retry behavior and compatible readers. |
| Documentation or examples | [Developer guide](DEVELOPER.md), [examples](test/examples.ts) | Verify links in the packed tree, render diagrams and run the commands described. |

## Test material

Use synthetic inputs and disposable providers. Preserve fixture bytes. When adding a format, add a separately generated sample with its producer version, relevant settings, expected plaintext and generation procedure. Include the storage profile and exact input byte length. Keep identifying details and active application material out of the repository.

When changing context fields, keyrings or SDK versions, run the [locale checks](COMPATIBILITY.md#context-ordering) and test the page and worker with the same stored messages.

A writer and reader developed together can agree on an incompatible representation. Keep independent read samples and test candidate output with the intended consuming applications. See [compatibility](COMPATIBILITY.md#qualify-a-reader-or-writer).

## Dependency changes

1. Identify the affected direct dependency, peer or transitive package. Review the resolved version and license in the proposed lockfile.
2. Keep the development SDK and declared peer version aligned. Verify the host's keyring and package adapter resolve the intended browser SDK in each runtime.
3. Rebuild from a clean checkout, compile a consumer with strict declaration checks and exercise a browser page and a worker using the intended bundler settings.
4. Compare fixed samples, the archive inventory and dependency tree. Record new warnings and the decision about each. Explain any change in the documented runtime or storage requirements.

The library build skips dependency declaration checking. The consumer contract in `test/tsconfig.json` enables it. Preserve that distinction when investigating a type failure.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Existing ring fails to bind | Verify SDK module identity and the JavaScript realm that created the ring. |
| Browser and Node results differ | Verify the browser's secure context, Web Crypto support, Buffer shim and worker build settings. |
| A read differs at its first character | Compare the selected BOM policy and the input to decompression or JSON parsing. |
| A multipart write reports `invalid-state` | Check ordering, concurrent calls and whether a previous finish is already in progress. |
| Package inventory differs | Start in a fresh checkout. Compare source, emitted modules, declarations, guides and export targets. |

## Submitting work

Explain the change in public behavior, its effect on stored data, the host obligations and tests run. Identify any environments that remain untested. Update the affected guide, the decision map and the compatibility table in the same change. Use [private reporting](SECURITY.md#reporting) for sensitive material.
