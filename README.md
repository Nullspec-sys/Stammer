# StegaScope

StegaScope is a local-only browser workbench for steganography investigation. It screens files, images, and Unicode text for structural concealment, invisible channels, embedded payloads, statistical anomalies, and AI-era provenance or workflow markers.

It is a triage tool—not a one-click verdict. Findings distinguish observed evidence, interpretation, confidence, and recommended corroboration.

## Features

- Local SHA-256 evidence identity
- Magic-byte identification and extension mismatch checks
- PNG chunks and CRC validation; JPEG marker screening
- PNG, JPEG, GIF, WebP, and BMP trailing-data checks
- Embedded ZIP, PNG, JPEG, PDF, 7-Zip, RAR, and GZIP signatures
- Strings, metadata, entropy, container structure, and hex inspection
- C2PA/JUMBF and generative-workflow marker screening
- Variation-selector prompt-smuggling extraction
- Zero-width binary, Unicode tags, bidi controls, homoglyphs, comments, Base64, hex, and whitespace channels
- RGB-under-alpha checks, LSB statistics, and interactive bit planes
- Case notes, session activity log, JSON/CSV/standalone HTML exports
- Responsive and keyboard-operable interface
- No upload endpoint, analytics, account, cookie, or cloud persistence

## Deploy to GitHub Pages

1. Create a GitHub repository and add this project at its root.
2. Run `npm ci && npm run build`, then commit the generated root `index.html`, `favicon.svg`, and `assets` directory.
3. Push it to the `main` branch.
4. In **Settings → Pages**, either choose **GitHub Actions** or choose **Deploy from a branch → main → /(root)**.

Both deployment modes are supported. The build generates `dist` for the included Actions workflow and also synchronizes a browser-ready copy to the repository root. This prevents GitHub Pages from serving uncompiled TSX.

### If the page is blank

Inspect the deployed page source. A script path ending in `/src/main.tsx` means GitHub Pages is serving development source from an older package. Run `npm run build`, commit the newly generated root `index.html`, `favicon.svg`, and `assets` directory, then push again. The deployed script path should instead begin with `./assets/index-`.

For a manual build:

```bash
npm ci
npm test
npm run typecheck
npm run build
```

Publish the contents of `dist` with any static host. Asset paths are relative, so GitHub project pages work without changing a repository name or base path.

## AI-era checks

StegaScope detects C2PA/JUMBF labels, common generation workflow strings, model-control delimiters, and invisible variation-selector or tag channels. These markers can be copied or removed and do **not** prove AI generation. Vendor watermarks such as SynthID require their compatible detector.

## Limitations

- No negative result proves evidence is clean.
- Strong steganography can evade general screening.
- C2PA is provenance, not proof of hidden content or truthfulness.
- LSB statistics can false-positive after compression, resampling, or synthetic rendering.
- StegaScope does not decrypt, execute, decompress, or automatically carve payloads.
- The case log documents the browser session; it is not a signed chain of custody.

For consequential work, preserve originals and corroborate with specialist tools such as ExifTool, binwalk, zsteg, StegExpose, CyberChef, and a validated C2PA verifier.

## Privacy

The deployed page uses a restrictive Content Security Policy that blocks network connections. Evidence remains in browser memory until cleared or the tab is closed. For sensitive material, run a reviewed build from an isolated local machine.

## License

MIT. See [LICENSE](LICENSE).
