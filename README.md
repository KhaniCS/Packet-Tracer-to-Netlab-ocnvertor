# PT2NetLab

A browser-based converter for importing Cisco Packet Tracer labs into [NetLab](https://netlab.thecybersecguru.com/individual). Built to make networking exercises accessible on devices without the desktop Packet Tracer application.

## Features

- **File conversion:** `.pkt`, `.pka` and decrypted JSON.
- **Network translation:** topology, connections, IPv4 addressing and selected interface and VLAN configurations.
- **Original lab diagrams:** reconstructed network layouts, available annotations and assignment instructions.
- **Batch exports:** up to 12 labs, with translated JSON and diagram PNG files packaged together.
- **Local processing:** no server uploads, backend or external runtime dependencies.

## Usage

1. Open the converter and select or drag in your files.
2. Convert, review any notices and download the individual or combined ZIP archive.
3. Extract the archive and import the JSON files into NetLab. Use the accompanying diagrams as assignment references.

**Self-hosting:** Serve `index.html`, `styles.css` and `app.js` together over HTTPS using GitHub Pages or another static web host. No build step is required. If modifying either runtime asset, update its integrity hash in `index.html`.

## Compatibility and limitations

- Focuses on routers, switches, PCs and basic wired networks. Hardware substitutions and unsupported configurations may affect simulation behavior. Activity scoring is not supported.
- Diagram fidelity depends on available source geometry. Decrypted JSON may lack spatial information.
- Limits: 16 MiB per input, 64 MiB per decoded payload and up to 12 files per batch. Complex diagrams or large outputs may prevent ZIP preparation; converted JSON remains accessible through the file details.
- Export options depend on browser capabilities. This is an experimental utility, not a formally security-audited implementation.

## Credits

Developed with AI assistance.

- [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format)
- [Packet Tracer Converter](https://pt-convert.podik.cz/) — initial JSON conversion workflow
- [NetLab](https://netlab.thecybersecguru.com/individual) — target simulator

Independent project; not affiliated with Cisco or NetLab.

## License

[MIT License](LICENSE.txt).
