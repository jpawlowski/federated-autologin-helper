# Vendored front-end libraries

These are committed rather than fetched at build time, so the server build needs no Node
toolchain and the artifact is reproducible.

| File | Source | Version |
|---|---|---|
| `htmx.min.js` | https://unpkg.com/htmx.org/dist/htmx.min.js | 2.0.4 |
| `alpine.min.js` | https://cdn.jsdelivr.net/npm/alpinejs/dist/cdn.min.js | 3.14.8 |

They are served as files, never inlined, which is what allows the content security policy
to use `script-src 'self'` with no `unsafe-inline`.

To update: replace the file, update the version above, and check the policy still holds.
