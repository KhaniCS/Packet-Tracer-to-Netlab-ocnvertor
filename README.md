# PT2NetLab

A browser-based converter for importing Cisco Packet Tracer labs into [NetLab](https://netlab.thecybersecguru.com/individual). Built to make networking exercises accessible on tablets and other devices without the desktop Packet Tracer application.

## Features

- Direct `.pkt` and `.pka` decoding, with decrypted JSON as a fallback.
- Translation of network topology, device connections, IPv4 addressing and selected interface and VLAN configurations.
- Batch conversion of up to 12 files, with individual JSON exports, automatic ZIP preparation and native saving or sharing where supported.
- Topology previews, preserved assignment notes, separate conversion notices and errors, and system-aware light and dark themes.
- Local file processing with no backend, server uploads or external runtime dependencies.

## Usage

1. Open the hosted converter and select or drag in your Packet Tracer files.
2. Convert, review the results and export individual JSON files or the batch ZIP archive.
3. Import the JSON files into NetLab.

To self-host, serve `index.html`, `styles.css` and `app.js` from the same directory over HTTPS using GitHub Pages or another static web host. No build step is required.

## Implementation

The conversion pipeline verifies and decrypts Packet Tracer files using Twofish-128/EAX, decompresses the payload and extracts network data into a shared, indexed representation. Device and interface mappings are then resolved against NetLab's project schema.

The implementation uses cached cipher initialization, typed arrays, indexed topology lookups and native browser APIs. Sequential processing, bounded output retention, incremental DOM updates and automatic asynchronous ZIP preparation reduce unnecessary computation and memory use. A shared export subsystem uses capability detection rather than browser-specific logic; CSS handles automatic theme selection.

Development was AI-assisted, with iterative refinement driven by format analysis, real lab files, regression testing and performance profiling.

## Security

Input validation, bounded decompression, XML entity restrictions and sensitive-command redaction in generated notices help protect against malformed inputs and unintended disclosure. A restrictive Content Security Policy and SHA-384 Subresource Integrity checks limit unauthorized resource loading and network requests.

Use HTTPS and regenerate the integrity hashes in `index.html` whenever either runtime asset changes. Packet Tracer's public format key verifies file integrity, not author trust. CSP and integrity checks cannot protect against a compromised deployment or browser.

## Validation and limitations

Tested against Packet Tracer 8.2.2 labs, including cryptographic known-answer tests, malformed-file rejection and batch conversion checks. Support focuses on routers, switches, PCs and basic wired networks. Hardware substitutions, serial-to-Ethernet mapping and unsupported configurations may affect simulation behavior. Activity scoring is not supported.

Limits: 16 MiB per input, 64 MiB per decoded payload and 128 MiB of retained batch output. Export behavior depends on browser capabilities. Review notices and exported content before use or sharing. This is an experimental utility, not a formally security-audited implementation.

## References

- [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format)
- [Packet Tracer Converter](https://pt-convert.podik.cz/) — initial JSON conversion workflow
- [NetLab](https://netlab.thecybersecguru.com/individual) — target simulator

Independent project; not affiliated with Cisco or NetLab.
