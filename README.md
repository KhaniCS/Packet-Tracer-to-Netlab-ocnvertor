# PT2NetLab

PT2NetLab converts Cisco Packet Tracer labs into projects that can be opened in [NetLab](https://netlab.thecybersecguru.com/individual), a browser-based network simulator. It is intended for networking students who want to practise existing Packet Tracer exercises on devices without the desktop application, including phones and tablets.

## Getting started

**Requirements:** a current web browser and a Packet Tracer `.pkt` or `.pka` file, or decrypted Packet Tracer JSON. No Packet Tracer installation is required for conversion.

To run the converter yourself, download the repository and serve its `index.html`, `styles.css` and `app.js` together using a static web server. For example, if Python 3 is installed, run this command from the project directory:

```sh
python -m http.server 8000 --bind 127.0.0.1
```

Open [localhost:8000](http://localhost:8000) in your browser. No build step or additional application dependencies are required. Use HTTPS when hosting publicly.

## Usage

1. Select or drop your lab files into the converter (up to 12 files, 16 MiB each).
2. Select **Convert to NetLab** and review the conversion notices and errors.
3. Download the prepared ZIP package and extract it.
4. Open [NetLab](https://netlab.thecybersecguru.com/individual) and import the converted JSON. Refer to the accompanying PNG for the original topology and lab annotations.

For example, converting `lab.pkt` produces a package containing:

```text
lab-NetLab/
  lab-NetLab.json
  lab-NetLab-diagram.png
```

Each successfully packaged lab has its own folder. The original diagram can also be previewed before downloading.

## Compatibility and privacy

- Supports routers, switches, PCs, wired connections, basic IPv4 addressing and selected interface and VLAN configurations.
- Devices and interfaces may be substituted, including serial links with Ethernet. Some configurations, diagrams and activity instructions cannot be fully reproduced; activity scoring is not supported. Check the imported lab before relying on it.
- Conversion takes place on your device without uploading files to a conversion server.

## Troubleshooting and help

- If direct decoding fails, try decrypted JSON from [Packet Tracer Converter](https://pt-convert.podik.cz/). Some source diagram information may be unavailable in JSON input.
- If saving fails, try another available export option or a full browser rather than an embedded web view. If ZIP preparation fails, the **Raw JSON / copy fallback** under the file's details can recover the converted project.
- For reproducible problems, report the browser, source file type, error message and steps to reproduce through the repository's Issues tab, if enabled. Avoid sharing sensitive lab data.

## Acknowledgements

Developed with AI assistance. Direct decoding uses the published [Packet Tracer file format documentation](https://github.com/aacanadaa/packet-tracer-pkt-format). The [Packet Tracer Converter](https://pt-convert.podik.cz/) provides the alternative JSON workflow.

An independent project; not affiliated with Cisco or NetLab.

## License

The distributed source package includes the [MIT license](LICENSE.txt).
