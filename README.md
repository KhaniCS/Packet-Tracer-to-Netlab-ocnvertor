# PT2NetLab

A browser-based converter for importing Cisco Packet Tracer labs into [NetLab](https://netlab.thecybersecguru.com/individual). Built to make networking exercises accessible on tablets and other devices without the desktop Packet Tracer application.

## Features

- Direct `.pkt` and `.pka` decoding, with decrypted JSON as a fallback.
- Translation of network topology, device connections, IPv4 addressing and selected interface and VLAN configurations.
- Batch conversion of up to 12 files, with individual JSON or ZIP downloads.
- Topology previews, preserved assignment notes and explicit warnings for unsupported features.
- Local file processing with no backend, server uploads or runtime dependencies.

## Usage

1. Open the hosted converter and select or drag in your Packet Tracer files.
2. Convert and download the resulting JSON or ZIP archive.
3. Import the JSON files into NetLab.

To self-host, serve `index.html`, `styles.css` and `app.js` from the same directory using GitHub Pages or any static web server. No build step is required.

## Implementation

The conversion pipeline authenticates and decrypts Packet Tracer files using Twofish-128/EAX, decompresses the payload and extracts network data into a shared, indexed representation. Device and interface mappings are then resolved against NetLab's project schema.

The implementation uses cached cipher initialization, typed arrays for binary operations, indexed topology lookups and native browser APIs. Sequential processing, bounded output retention, incremental DOM updates and on-demand ZIP generation limit unnecessary computation and memory use.

Development was AI-assisted, with iterative refinement driven by format analysis, real lab files, regression testing and performance profiling.

## Validation and limitations

Tested against Packet Tracer 8.2.2 labs, including cryptographic known-answer tests, malformed-file rejection and batch conversion checks. Support currently focuses on routers, switches, PCs and basic wired networks. Hardware substitutions, serial-to-Ethernet mapping and unsupported configurations may affect simulation behavior. Activity scoring is not supported.

Limits: 16 MiB per input, 64 MiB per decoded payload and 128 MiB of retained batch output. Review conversion warnings before using imported labs. This is an experimental utility, not a formally security-audited implementation.

## References

- [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format)
- [Packet Tracer Converter](https://pt-convert.podik.cz/) — initial JSON conversion workflow
- [NetLab](https://netlab.thecybersecguru.com/individual) — target simulator

Independent project; not affiliated with Cisco or NetLab.
