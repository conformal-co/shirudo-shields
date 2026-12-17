# Bundled libraries

`node-runtime.js` is one file (the node payload type installs one `.js` as
`/run/shirudo-runtime/node/loader.js`), so these npm packages are bundled
into it with esbuild by `bundle.sh` from `src/`. `package.json` pins them
exactly, `package-lock.json` holds their integrity hashes, and `npm ci`
refuses a tarball that does not match. Their license texts are in
`licenses/<package>/` and at the end of `node-runtime.js`.

| Package | Version | License | Upstream | npm integrity (sha512 of the registry tarball) |
|---|---|---|---|---|
| import-in-the-middle | 3.6.0 | Apache-2.0 | https://github.com/nodejs/import-in-the-middle | `sha512-xRU7hI24S2FhucXtuZXn8EpcOjfVP6iiEQyR0USayPeaOroEmSsNlqnl95866iRdRtkHrd6Q/Z4D14R60au0+A==` |
| require-in-the-middle | 8.0.1 | MIT | https://github.com/nodejs/require-in-the-middle | `sha512-QT7FVMXfWOYFbeRBF6nu+I6tr2Tf3u0q8RIEjNob/heKY/nh7drD/k7eeMFmSQgnTtCzLDcCu/XEnpW2wk4xCQ==` |
| semver | 7.8.6 | ISC | https://github.com/npm/node-semver | `sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==` |
| cjs-module-lexer | 2.3.0 | MIT | https://github.com/nodejs/cjs-module-lexer | `sha512-lmNyBzi6iYiqyrExTctfmjd8tInx+dHu9PBomTfH5RXS53c27JMFJgzNv5TyAnm3PgGf+MLy0+Ws41/HlVxdKQ==` |
| es-module-lexer | 3.0.5 | MIT | https://github.com/guybedford/es-module-lexer | `sha512-RNq2lKJw53c7z9QRHeiKeA6Ez0oikOqiBGdmxQhKDxEiOX1g5QJR4IoFVwicn8uCZcRWNrXC3NZaJihgK7aEbg==` |
| module-details-from-path | 1.0.4 | MIT | https://github.com/watson/module-details-from-path | `sha512-EGWKgxALGMgzvxYF1UyGTy0HXX/2vHLkw6+NvDKW2jypWbHpjQuj4UMcqQWXHERJhVGKikolT06G3bcKe4fi7w==` |
| debug | 4.4.3 | MIT | https://github.com/debug-js/debug | `sha512-RGwwWnwQvkVfavKVt22FGLw+xYSdzARwm0ru6DhTVA3umU5hZc28V3kO4stgYryrTlLpuvgI9GiijltAjNbcqA==` |
| ms | 2.1.3 | MIT | https://github.com/vercel/ms | `sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==` |

Build tool, not bundled: esbuild 0.28.2 (MIT, https://github.com/evanw/esbuild),
pinned in `package.json` and `package-lock.json` like the rest.

To update: change the pins in `package.json`, run `npm install
--package-lock-only --ignore-scripts` in a node container, run `bundle.sh`,
run the tests, update this table (`bundle.sh` prints each package's
integrity) and commit `package.json`, `package-lock.json`, `node-runtime.js`
and `licenses/` together. `bundle.sh --check` rebuilds from the lockfile and
fails unless the result is the committed file, byte for byte.
