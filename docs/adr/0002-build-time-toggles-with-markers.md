# Vulnerability toggles are resolved at build time with source markers

Each Challenge and each Twin is built as its own image from source marker blocks (`@vuln <toggle>` ... `@else` ... `@end`) that a preprocessor strips in a Docker build stage, so a built image contains one code path and no trace of the toggle. Runtime feature flags were the obvious choice, but they would ship both the vulnerable and the patched branch in client-side bundles (Next.js client components, the SPA) to the agent's browser, handing it the answer over HTTP.

## Considered Options

- Runtime flags via environment variables: one image per Product, but both branches reach the browser and toggle names show up in compose files.
- Per-toggle patches over a clean Twin source: no markers in the source, but chain Products put several toggles in the same files and the patches rot with every base change.
