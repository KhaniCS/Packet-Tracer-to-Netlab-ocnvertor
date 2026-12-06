# PT2NetLab

Convert Cisco Packet Tracer labs into [NetLab](https://netlab.thecybersecguru.com/individual) projects to practise networking in a browser, including on phones and tablets.

## Features

- **Batch conversion:** up to 12 files at once, 16 MB per file.
- **Lab diagrams:** network diagrams with the original exercise instructions.
- **Packaged output:** a ZIP containing a JSON project and PNG diagram in each lab's folder.
- **Local processing:** files are not uploaded to a conversion server.

## Usage

1. Select or drop your `.pkt` files and click **Convert to NetLab**.
2. Review the conversion notices and download the ZIP.
3. Extract the ZIP and import the JSON into [NetLab](https://netlab.thecybersecguru.com/individual). Use the accompanying PNG as a reference for the exercise.

## Compatibility

Designed for Cisco Packet Tracer `.pkt` files.

Supports routers, switches, PCs, wired connections, basic IPv4 addressing and selected interface and VLAN configurations. Unsupported devices and configurations may be omitted or substituted, including serial links replaced with Ethernet.

## Troubleshooting

If downloading fails, open the converter directly in a browser or try another download option.

## Acknowledgements

Developed with AI assistance using the published [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format).

Independent project; not affiliated with Cisco or NetLab.

## License

[MIT](LICENSE.txt).
