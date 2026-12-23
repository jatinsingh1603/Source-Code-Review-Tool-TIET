# Swagger UI, bundled

`swagger-ui-bundle.js` and `swagger-ui.css` are the unmodified files of the npm package `swagger-ui-dist` 5.36.0 (Apache-2.0; `LICENSE`, `NOTICE` and `swagger-ui-bundle.js.LICENSE.txt` beside them). They are bundled so that `/api/docs` works with no network and no browser contacts another host. `init.js` is CodeKavach's own.

To update: download the package with `npm pack swagger-ui-dist@<version>`, replace the five files, and change the version and the two SHA-256 values in `tests/unit/server/test_api_docs.py` and the version here and in `RESOURCE.md`.
