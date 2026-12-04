# Packet-Tracer-to-Netlab-ocnvertor

#Vibe coded

Packet Tracer → NetLab Converter
A lightweight, browser-based utility that converts decrypted Cisco Packet Tracer JSON into editable NetLab network projects. Built for students and networking enthusiasts who want to work on their labs from a phone or tablet without installing Cisco Packet Tracer.

Experimental release · v0.1.0
Why this exists
Cisco Packet Tracer assignments are often distributed as .pkt files, which can be difficult to use on mobile devices. This project bridges the gap between Packet Tracer's decrypted file format and NetLab's JSON project format, allowing supported network topologies to be reconstructed in a browser-based simulator.

It is a format converter, not a replacement for Cisco's simulation engine.
Features
- Browser-only conversion, with no backend or external JavaScript dependencies.
- File selection, drag-and-drop, and manual JSON input.
- Router, switch, and PC conversion using NetLab device templates.
- Device names, supported interface configurations, and cable connections.
- Basic IPv4 addresses, subnet masks, gateways, and selected VLAN settings.
- Optional serial-to-Ethernet link substitution.
- Automatic layout when source coordinates are missing or overlap.
- Network topology preview, original lab notes, and conversion warnings.
- Downloadable NetLab JSON and conversion reports.
How to use
1. Open the Packet Tracer Converter.
2. Upload your original .pkt or .pka file and select Decrypt to simplified JSON, with metadata enabled.
3. Download the decrypted JSON file.
4. Open this project's converter webpage.
5. Choose or drag in the decrypted JSON, select your conversion options, and click Convert to NetLab.
6. Review any warnings and download the NetLab JSON.
7. Open NetLab and import the converted project.
8. Verify the topology and device configurations before beginning your lab.
On iOS or iPadOS, if the original .pkt file is greyed out in the decryption tool's file picker, try dragging it from the Files app onto the webpage. Do not rename it to .xml: that may trigger the opposite conversion direction.

Conversion workflow
Original Packet Tracer (.pkt / .pka)
                 |
                 v
       Packet Tracer Converter
                 |
                 v
          Decrypted JSON
                 |
                 v
       This project's converter
                 |
                 v
          NetLab JSON (v1.0)
                 |
                 v
         Interactive NetLab lab
Compatibility
Source device or feature	Current handling
Routers	Mapped to an ISR4331 template
Switches	Mapped to a Catalyst 2960-24TT template
PC-PT	Mapped to a NetLab PC
Supported Ethernet interfaces	Mapped to corresponding or compatible ports
Serial links	Optionally mapped to spare router Ethernet ports
IPv4 addressing	Basic supported fields and CLI commands translated
VLANs	Selected VLAN and access/trunk settings translated
Original lab notes	Retained in project metadata and conversion report
Unsupported devices and links	Omitted with warnings


A manually generated prototype was successfully imported into NetLab using a VLSM lab with two routers, four switches, four PCs, and nine links. This demonstrates the approach on that topology; it does not establish compatibility with every assignment or every NetLab release.
Limitations
- Raw .pkt, .pka, and native XML files are not accepted directly. Decryption to simplified JSON is a separate step.
- The converter does not run Cisco IOS or simulate network traffic itself.
- Router and switch models may be substituted. Interface names and hardware capabilities can differ from the originals.
- Serial-to-Ethernet substitution does not reproduce serial WAN behavior, clocking, or encapsulation.
- Static routes, advanced routing protocols, ACLs, NAT, DHCP configuration, wireless networks, and other advanced features are not fully translated.
- Generic source port records may be ambiguous; some settings or connections may be omitted. The warnings are not an exhaustive audit of every source setting.
- Cisco activity grading, assessment logic, and .pkt export are not supported.
- Mobile browser compatibility and additional topology types require further testing.
Keep the original Packet Tracer file and check the converted network before relying on it for coursework.
Privacy
The converter processes input files locally using JavaScript in the browser. The converter does not upload network files to a server. The separate decryption tool and NetLab have their own privacy practices.

Converted files and reports can contain IP addresses, MAC addresses, network names, assignment instructions, and configuration commands, potentially including credentials. Review and redact them before sharing publicly. Do not commit private lab files or real network configurations to this repository.
Run or host the converter
No installation, package manager, or build step is required.
- Rename Packet-Tracer-to-NetLab.html to index.html if necessary.
- Open index.html in a JavaScript-capable browser, or serve it from a static web host.
- For GitHub Pages, place index.html in the repository root, then enable Pages under Settings → Pages and choose the main branch and root directory.
On mobile devices, opening the hosted webpage may work better than previewing a local HTML file in a file manager.
Contributing
Bug reports and improvements are welcome. Useful reports include the source device model, interface names, conversion warnings, and expected versus actual behavior. Use a minimal, anonymized example when sharing a lab.

Potential improvements include more hardware templates, native serial links, static routing, additional configuration translation, and automated compatibility tests.
Credits
- Packet Tracer Converter — upstream tool used to decrypt Packet Tracer files.
- NetLab by TheCyberSecGuru — target network simulator and project format.
- Cisco Packet Tracer — source network simulator and file format.
This is an independent compatibility project, not an official Cisco or NetLab product. Product names are used for identification only.
License
No open-source license is currently specified. A license should be selected and added as a separate LICENSE file before inviting others to redistribute or modify the project.
