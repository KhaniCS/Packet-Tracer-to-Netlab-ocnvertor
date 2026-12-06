# PT2NetLab

Convert Cisco Packet Tracer labs into [NetLab](https://netlab.thecybersecguru.com/individual) projects to practise networking in a browser, including on phones and tablets.

## Features

- **Batch conversion:** up to 12 files at once, 16 MiB per file.
- **Lab diagrams:** reconstructed source topology and assignment annotations.
- **Packaged output:** a ZIP containing a JSON project and PNG diagram in each lab's folder.
- **Local processing:** files are not uploaded to a conversion server.

## Usage

1. Open PT2NetLab in a current web browser.
2. Select or drop your Packet Tracer files and click **Convert to NetLab**.
3. Review the conversion notices and download the prepared ZIP.
4. Extract the archive and import the JSON into [NetLab](https://netlab.thecybersecguru.com/individual). Use the accompanying PNG as a reference for the exercise.

## Compatibility

- **`.pkt`:** primary supported format; tested with Packet Tracer 8.2.2 labs.
- **Decrypted Packet Tracer JSON:** generally converts successfully, but diagram fidelity is reduced. Available through [Packet Tracer Converter](https://pt-convert.podik.cz/) if direct decoding fails.
- **`.pka`:** untested.

Supports routers, switches, PCs, wired connections, basic IPv4 addressing and selected interface and VLAN configurations. Unsupported devices and configurations may be omitted or substituted, including serial links replaced with Ethernet. Activity scoring is not supported.

## Troubleshooting

- If downloading fails, try an alternative export option or open the converter in a full browser rather than an embedded web view.
- If ZIP preparation fails, recover the converted project using **Raw JSON / copy fallback** in the individual file's details.

## Acknowledgements

Developed with AI assistance using the published [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format).

Independent project; not affiliated with Cisco or NetLab.

## License

[MIT](LICENSE.txt).
