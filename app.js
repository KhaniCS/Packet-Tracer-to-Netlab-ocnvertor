(()=>{
'use strict';
/* Original JavaScript implementation of the published Twofish-128 and EAX algorithms.
   Packet Tracer container format documented at https://github.com/aacanadaa/packet-tracer-pkt-format
   No upstream converter source copied. Read-only interoperability. */
function twofish128(key) {
    if (key.length !== 16)
        throw Error('Twofish-128 key required');
    // Twofish q permutations (four 4-bit tables per permutation).
    const qn = [
        [
            [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
            [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
            [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
            [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10]
        ],
        [
            [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
            [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
            [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
            [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10]
        ]
    ];
    const r4 = x => (x >>> 1) | ((x & 1) << 3);
    const q = qn.map(t => Uint8Array.from({ length: 256 }, (_, x) => {
        let a = x >>> 4, b = x & 15;
        let u = a ^ b, v = a ^ r4(b) ^ ((a << 3) & 8);
        a = t[0][u];
        b = t[1][v];
        u = a ^ b;
        v = a ^ r4(b) ^ ((a << 3) & 8);
        return (t[3][v] << 4) | t[2][u];
    }));
    function mul(a, b, p) {
        let x = 0;
        while (b) {
            if (b & 1) x ^= a;
            b >>>= 1;
            a <<= 1;
            if (a & 256) a ^= p;
        }
        return x;
    }
    const mds = [[1, 239, 91, 91], [91, 239, 239, 1], [239, 91, 1, 239], [239, 1, 239, 91]];
    const rs = [[1, 164, 85, 135, 90, 88, 219, 158], [164, 86, 130, 243, 30, 198, 104, 229], [2, 161, 252, 193, 71, 174, 61, 25], [164, 85, 135, 90, 88, 219, 158, 3]];
    const word = (a, i = 0) => (a[i] | a[i + 1] << 8 | a[i + 2] << 16 | a[i + 3] << 24) >>> 0;
    const byte = (x, j) => (x >>> (j * 8)) & 255, rol = (x, n) => (x << n | x >>> (32 - n)) >>> 0, ror = (x, n) => rol(x, 32 - n);
    const me = [word(key, 0), word(key, 8)], mo = [word(key, 4), word(key, 12)];
    const s = [1, 0].map(i => word(rs.map(row => row.reduce((v, c, j) => v ^ mul(c, key[i * 8 + j], 0x14d), 0))));
    const seq = [[0, 0, 1], [1, 0, 0], [0, 1, 1], [1, 1, 0]];
    function col(x, j, L) { const [a, b, c] = seq[j]; let y = q[c][q[b][q[a][x] ^ byte(L[1], j)] ^ byte(L[0], j)]; return word(mds.map(row => mul(row[j], y, 0x169))); }
    function h(x, L) { return (col(byte(x, 0), 0, L) ^ col(byte(x, 1), 1, L) ^ col(byte(x, 2), 2, L) ^ col(byte(x, 3), 3, L)) >>> 0; }
    const K = [];
    for (let i = 0; i < 20; i++) {
        let a = h((2 * i) * 0x01010101, me), b = rol(h((2 * i + 1) * 0x01010101, mo), 8);
        K.push((a + b) >>> 0, rol((a + 2 * b) >>> 0, 9));
    }
    const tab = seq.map((_, j) => Uint32Array.from({ length: 256 }, (_, x) => col(x, j, s)));
    const g = x => (tab[0][byte(x, 0)] ^ tab[1][byte(x, 1)] ^ tab[2][byte(x, 2)] ^ tab[3][byte(x, 3)]) >>> 0;
    // Read all four words before writing, so input and output may alias safely.
    return (block, out = new Uint8Array(16)) => {
        let a = word(block) ^ K[0], b = word(block, 4) ^ K[1];
        let c = word(block, 8) ^ K[2], d = word(block, 12) ^ K[3];
        for (let r = 0; r < 16; r += 2) {
            let t = g(a), u = g(rol(b, 8));
            c = ror(c ^ ((t + u + K[8 + 2 * r]) >>> 0), 1);
            d = rol(d, 1) ^ ((t + 2 * u + K[9 + 2 * r]) >>> 0);
            t = g(c);
            u = g(rol(d, 8));
            a = ror(a ^ ((t + u + K[10 + 2 * r]) >>> 0), 1);
            b = rol(b, 1) ^ ((t + 2 * u + K[11 + 2 * r]) >>> 0);
        }
        c ^= K[4]; d ^= K[5]; a ^= K[6]; b ^= K[7];
        for (let j = 0; j < 4; j++) {
            out[j] = byte(c, j);
            out[4 + j] = byte(d, j);
            out[8 + j] = byte(a, j);
            out[12 + j] = byte(b, j);
        }
        return out;
    };
}

const PKT_LIMIT = 16 * 1024 * 1024;
const XML_LIMIT = 64 * 1024 * 1024;
// CMAC subkey doubling in GF(2^128), with the standard reduction polynomial.
function cmacDouble(input) {
    const result = new Uint8Array(16);
    let carry = 0;
    for (let i = 15; i >= 0; i--) {
        result[i] = (input[i] << 1) | carry;
        carry = input[i] >>> 7;
    }
    if (carry) result[15] ^= 0x87;
    return result;
}
// Fixed-format cipher context is initialized lazily, once per page session.
let packetCipher;
function cipherContext() {
    if (packetCipher)
        return packetCipher;
    const E = twofish128(new Uint8Array(16).fill(0x89)), k1 = cmacDouble(E(new Uint8Array(16))), k2 = cmacDouble(k1);
    function omac(domain, body) {
        const state = new Uint8Array(16);
        state[15] = domain;
        if (!body.length) {
            for (let j = 0; j < 16; j++)
                state[j] ^= k1[j];
            return E(state, state);
        }
        E(state, state);
        let i = 0;
        for (; i + 16 < body.length; i += 16) {
            for (let j = 0; j < 16; j++)
                state[j] ^= body[i + j];
            E(state, state);
        }
        const remaining = body.length - i, key = remaining === 16 ? k1 : k2;
        for (let j = 0; j < 16; j++)
            state[j] ^= key[j] ^ (j < remaining ? body[i + j] : j === remaining ? 128 : 0);
        return E(state, state);
    }
    const nonce = omac(0, new Uint8Array(16).fill(0x10)), header = omac(1, new Uint8Array(0));
    const mask = Uint8Array.from(nonce, (v, i) => v ^ header[i]);
    return packetCipher = { E, omac, nonce, mask };
}
function pktUnseal(raw) {
    const n = raw.length;
    if (n < 25 || n > PKT_LIMIT)
        throw Error('Unsupported file size (maximum 16 MiB).');
    const { E, omac, nonce, mask } = cipherContext();
    // Own the decoded buffer; the selected file is never mutated.
    const a = new Uint8Array(n);
    for (let i = 0; i < n; i++)
        a[i] = raw[n - 1 - i] ^ ((n * (1 - i)) & 255);
    const ct = a.subarray(0, n - 16), tag = a.subarray(n - 16), auth = omac(2, ct);
    let diff = 0;
    for (let i = 0; i < 16; i++)
        diff |= tag[i] ^ mask[i] ^ auth[i];
    if (diff)
        throw Error('Packet Tracer authentication failed. File is damaged or uses an unsupported format.');
    // Authenticate before decrypting or passing any bytes to the XML parser.
    const counter = nonce.slice(), ks = new Uint8Array(16), len = ct.length;
    for (let i = 0; i < len; i += 16) {
        E(counter, ks);
        const count = Math.min(16, len - i);
        for (let j = 0; j < count; j++)
            ct[i + j] ^= ks[j] ^ ((len - i - j) & 255);
        for (let j = 15; j >= 0; j--) {
            counter[j]++;
            if (counter[j])
                break;
        }
    }
    return ct;
}
async function decodePkt(raw) {
    const q = pktUnseal(raw);
    const size = new DataView(q.buffer, q.byteOffset, q.byteLength).getUint32(0);
    if (!size || size > XML_LIMIT)
        throw Error('Decompressed file exceeds the 64 MiB safety limit.');
    if (typeof DecompressionStream !== 'function')
        throw Error('This browser lacks native decompression. Use a current browser or JSON fallback.');
    let cursor = 4;
    // A bounded view stream feeds native inflation without first copying into a Blob.
    const input = new ReadableStream({
        pull(controller) {
            if (cursor >= q.length) {
                controller.close();
                return;
            }
            const end = Math.min(cursor + 65536, q.length);
            controller.enqueue(q.subarray(cursor, end));
            cursor = end;
        }
    });
    const reader = input.pipeThrough(new DecompressionStream('deflate')).getReader();
    const out = new Uint8Array(size);
    let pos = 0;
    try {
        while (true) {
            let { done, value } = await reader.read();
            if (done)
                break;
            if (pos + value.length > size)
                throw Error('Decompressed size mismatch.');
            out.set(value, pos);
            pos += value.length;
        }
    }
    finally {
        await reader.cancel().catch(() => { });
    }
    if (pos !== size)
        throw Error('Decompressed size mismatch.');
    return new TextDecoder('utf-8', { fatal: true }).decode(out);
}

const norm = s => String(s || '').trim().toLowerCase().replace(/^gigabitethernet/, 'gi').replace(/^fastethernet/, 'fa').replace(/^serial/, 'se').replace(/^ethernet/, 'eth');
// The canonical graph holds source records, an ordered edge list and adjacency by name.
// Port names on edges are normalized at insertion; no adapter builds a second graph.
const EMPTY_PORTS = new Set();
function createNetwork(filename) {
    return {
        devices: new Map(), links: [], linked: new Map(), notes: [], warnings: [], filename
    };
}
// Validate only fields consumed by the translator. Ignore unknown metadata.
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const scalar = (value, limit = 1024) => value == null ||
    typeof value === 'string' && value.length <= limit ||
    typeof value === 'number' && Number.isFinite(value) || typeof value === 'boolean';
const textField = (value, limit) => typeof value === 'string' && value.length <= limit;
const optionalText = (value, limit) => value == null || textField(value, limit);
function validateDevice(name, source) {
    if (!textField(name, 1024) || !name.trim() || !record(source) || !textField(source.type, 1024))
        throw Error('Invalid device identity.');
    for (const key of ['model', 'power', 'gateway', 'defaultGateway', 'DefaultGateway'])
        if (!scalar(source[key])) throw Error('Invalid device field: ' + key);
    if (!optionalText(source.notes, 1048576)) throw Error('Invalid device notes.');
    const cfg = source.config;
    if (cfg != null && !(textField(cfg, 1048576) || Array.isArray(cfg) && cfg.length <= 20000 && cfg.every(line => textField(line, 16384))))
        throw Error('Invalid or oversized device configuration.');
    if (source.ports != null) {
        if (!record(source.ports)) throw Error('Invalid port list.');
        const ports = Object.entries(source.ports);
        if (ports.length > 512) throw Error('Maximum 512 ports per device.');
        for (const [key, port] of ports) {
            if (!textField(key, 1024) || !record(port)) throw Error('Invalid port record.');
            for (const field of ['Name', 'Type', 'Mac', 'Ip', 'Subnet', 'Power', 'Gateway', 'DefaultGateway', 'Dhcp'])
                if (!scalar(port[field])) throw Error('Invalid port field: ' + field);
        }
    }
    if (source.vlans != null && (!Array.isArray(source.vlans) || source.vlans.length > 4094 ||
        !source.vlans.every(v => record(v) && scalar(v.id) && scalar(v.name))))
        throw Error('Invalid VLAN list.');
}
function addDevice(network, name, source) {
    if (network.devices.size >= 500)
        throw Error('Maximum 500 source devices per file.');
    if (network.devices.has(name))
        throw Error('Duplicate device name: ' + name);
    validateDevice(name, source);
    network.devices.set(name, source);
}
function addLink(network, from, fromPort, to, toPort) {
    if (network.links.length >= 2000)
        throw Error('Maximum 2,000 links per file.');
    if (![from, fromPort, to, toPort].every(v => textField(v, 1024) && v.trim()))
        throw Error('Invalid cable endpoint.');
    const a = norm(fromPort), b = norm(toPort);
    network.links.push({
        FromDevice: from, FromPort: fromPort, ToDevice: to, ToPort: toPort, a, b
    });
    function index(name, port) {
        let ports = network.linked.get(name);
        if (!ports)
            network.linked.set(name, ports = new Set());
        ports.add(port);
    }
    index(from, a);
    index(to, b);
}
function indexNetwork(pt, filename = 'Packet Tracer') {
    if (!record(pt) || !record(pt.devices) || !Array.isArray(pt.links)) {
        throw Error('Expected decrypted Packet Tracer JSON with a devices object and links array. NetLab JSON is not supported.');
    }
    const original = pt.metadata?.originalFilename;
    if (!optionalText(original, 1024)) throw Error('Invalid source filename.');
    const network = createNetwork(original || filename);
    const entries = Object.entries(pt.devices);
    if (entries.length > 500 || pt.links.length > 2000)
        throw Error('Maximum 500 source devices and 2,000 links per file.');
    for (const [name, source] of entries)
        addDevice(network, name, source);
    for (const link of pt.links) {
        if (!link || typeof link !== 'object')
            throw Error('Invalid cable record.');
        addLink(network, link.FromDevice, link.FromPort, link.ToDevice, link.ToPort);
    }
    for (const field of ['extractionWarnings', 'notes', 'activityInstructions']) {
        const list = pt[field];
        if (list == null) continue;
        if (!Array.isArray(list) || list.length > 20000) throw Error('Invalid ' + field + ' list.');
        for (const item of list) {
            if (field === 'notes' && !record(item)) throw Error('Invalid note record.');
            const text = field === 'notes' ? item.text : field === 'activityInstructions' && typeof item !== 'string' ? JSON.stringify(item) : item;
            if (!optionalText(text, 1048576)) throw Error('Invalid or oversized ' + field + ' entry.');
            if (text) (field === 'extractionWarnings' ? network.warnings : network.notes).push(text);
        }
    }
    return network;
}

// XML adapter: extract only the fields consumed by the shared graph translator.
function extractPktNetwork(xml, filename) {
    if (/<!DOCTYPE\b|<!ENTITY\b/i.test(xml))
        throw Error('XML declarations for external or custom entities are not supported.');
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    if (doc.querySelector('parsererror'))
        throw Error('Packet Tracer XML is not well formed; refusing partial conversion. Use the JSON fallback for this file.');
    const root = doc.documentElement;
    if (root.tagName !== 'PACKETTRACER5')
        throw Error('Unsupported Packet Tracer document type.');
    const kids = (el, tag) => { const matches = []; for (let p = el?.firstElementChild; p; p = p.nextElementSibling)
        if (p.tagName === tag)
            matches.push(p); return matches; }, child = (el, tag) => { for (let p = el?.firstElementChild; p; p = p.nextElementSibling)
        if (p.tagName === tag)
            return p; }, txt = (el, tag) => child(el, tag)?.textContent?.trim() || '';
    const network = child(root, 'NETWORK'), list = kids(child(network, 'DEVICES'), 'DEVICE');
    if (!list.length || list.length > 500)
        throw Error('No supported device list, or more than 500 devices.');
    const graph = createNetwork(filename), refs = new Map();
    for (const item of list) {
        const en = child(item, 'ENGINE'), type = child(en, 'TYPE'), name = txt(en, 'NAME'), ref = txt(en, 'SAVE_REF_ID');
        if (!name || !ref || !type)
            throw Error('Device missing required identity fields.');
        if (graph.devices.has(name) || refs.has(ref))
            throw Error('Duplicate device names or references; use JSON fallback.');
        refs.set(ref, name);
        const logical = child(child(item, 'WORKSPACE'), 'LOGICAL'), x = txt(logical, 'X'), y = txt(logical, 'Y'), ports = Object.create(null);
        const ps = Array.from(en.getElementsByTagName('PORT')).filter(p => p.children.length && child(p, 'TYPE'));
        if (ps.length > 512)
            throw Error('Too many ports on ' + name);
        ps.forEach((p, i) => { const key = 'Port_' + i; ports[key] = {
            Name: txt(p, 'NAME') || key, Type: txt(p, 'TYPE'), Mac: txt(p, 'MACADDRESS'), Ip: txt(p, 'IP'), Subnet: txt(p, 'SUBNET'), Power: txt(p, 'POWER'), Gateway: txt(p, 'PORT_GATEWAY'), Dhcp: txt(p, 'PORT_DHCP_ENABLE')
        }; });
        const config = kids(child(en, 'RUNNINGCONFIG'), 'LINE').map(p => p.textContent);
        const vlans = kids(child(en, 'VLANS'), 'VLAN').map(p => ({ id: p.getAttribute('number'), name: p.getAttribute('name') }));
        addDevice(graph, name, {
            type: type.textContent.trim(), model: type.getAttribute('model') || '', notes: txt(en, 'DESCRIPTION'), config, ports, coordinates: x && y ? { x: Number(x), y: Number(y) } : null, power: txt(en, 'POWER'), gateway: txt(en, 'GATEWAY'), vlans
        });
    }
    const sourceLinks = kids(child(network, 'LINKS'), 'LINK');
    if (sourceLinks.length > 2000)
        throw Error('Too many links.');
    for (const link of sourceLinks) {
        const c = child(link, 'CABLE');
        if (!c) {
            graph.warnings.push('Non-cable link omitted: ' + (txt(link, 'TYPE') || 'unknown type'));
            continue;
        }
        const from = refs.get(txt(c, 'FROM')), to = refs.get(txt(c, 'TO')), p = kids(c, 'PORT').map(x => x.textContent.trim());
        if (!from || !to || p.length !== 2 || !p.every(Boolean))
            throw Error('Cable endpoint could not be resolved; refusing incomplete conversion.');
        addLink(graph, from, p[0], to, p[1]);
    }
    for (const n of root.getElementsByTagName('NOTE')) {
        const text = txt(n, 'TEXT');
        if (text)
            graph.notes.push(text);
    }
    if (/\.pka$/i.test(filename))
        graph.warnings.push('Packet Tracer activity scoring and embedded instructions are not fully supported.');
    return graph;
}

// Shared defaults; mutable port arrays and security records are owned by each port.
const COMMON_DEVICE = {
    "id": "",
    "layer3": false,
    "poe": false,
    "hostname": "",
    "x": 0,
    "y": 0,
    "width": 60,
    "height": 60,
    "powered": true,
    "arpTable": {},
    "neighborTable": {},
    "ipv6NeighborTable": {},
    "wireless": null
};
const DEVICE_DEFAULTS = {
    "router": {
        "modelId": "4331",
        "model": "ISR4331",
        "fullName": "Cisco ISR 4331 Router",
        "type": "router",
        "category": "ISR 4000",
        "isModular": true,
        "slots": [
            {
                "id": "nim0",
                "name": "NIM Slot 0",
                "compatible": [
                    "NIM-2T",
                    "NIM-1T",
                    "NIM-2FXS",
                    "NIM-4E"
                ],
                "installedModule": null,
                "modulePorts": []
            },
            {
                "id": "nim1",
                "name": "NIM Slot 1",
                "compatible": [
                    "NIM-2T",
                    "NIM-1T",
                    "NIM-2FXS",
                    "NIM-4E"
                ],
                "installedModule": null,
                "modulePorts": []
            }
        ],
        "config": {
            "dhcp": {
                "enabled": false,
                "poolName": "",
                "network": "",
                "subnet": "",
                "startIp": "",
                "endIp": "",
                "gateway": "",
                "dns": "",
                "domainName": "",
                "leaseTime": 1
            },
            "hsrpGroups": {},
            "vrrpGroups": {},
            "ospf": {
                "enabled": false,
                "processId": 1,
                "routerId": "",
                "areaNetworks": [],
                "passiveInterfaces": [],
                "neighbors": []
            },
            "eigrp": {
                "enabled": false,
                "as": 1,
                "networks": [],
                "passiveInterfaces": [],
                "neighbors": []
            },
            "bgp": {
                "enabled": false,
                "as": "",
                "routerId": "",
                "networks": [],
                "neighbors": [],
                "neighborStatus": []
            },
            "subinterfaces": [],
            "wan": {
                "encapsulation": "hdlc",
                "pppoe": false,
                "username": "",
                "password": "",
                "latency": 0
            },
            "mode": "user",
            "currentInterface": null,
            "currentInterfaceRange": []
        },
        "routingTable": []
    },
    "switch": {
        "modelId": "2960-24TT",
        "model": "2960-24TT",
        "fullName": "Cisco Catalyst 2960-24TT Switch",
        "type": "switch",
        "category": "Catalyst 2960",
        "isModular": false,
        "slots": [],
        "config": {
            "stp": {
                "enabled": true,
                "mode": "pvst",
                "priority": 32768
            },
            "vlans": [],
            "etherChannelGroups": [],
            "vlanInterfaces": [],
            "stpIsRoot": true,
            "stpRootPort": null,
            "stpRootBridgeId": "",
            "stpRootBridgeMac": "",
            "stpRootPriority": 32768
        },
        "macTable": {},
        "vlanDatabase": {
            "1": {
                "name": "default"
            }
        }
    },
    "enddevice": {
        "modelId": "PC",
        "model": "PC",
        "fullName": "PC",
        "type": "enddevice",
        "category": "End Devices",
        "isModular": false,
        "slots": [],
        "config": {},
        "routingTable": []
    }
};
const PORT_DEFAULTS = {
    "type": "ethernet",
    "status": "down",
    "mac": "",
    "ip": null,
    "subnet": null,
    "vlan": 1,
    "switchportMode": "access",
    "nativeVlan": 1,
    "stpState": "FORWARDING",
    "stpPortfast": false,
    "stpBpduGuard": false,
    "stpRootGuard": false,
    "etherChannelGroup": null,
    "etherChannelMode": "active",
    "ipv6": null,
    "ipv6Prefix": null,
    "linkLocal": null,
    "adminStatus": "up",
    "speed": "auto",
    "duplex": "auto",
    "mtu": 1500
};
const SECURITY_DEFAULTS = {
    "enabled": false,
    "maxMacAddresses": 1,
    "violationAction": "shutdown",
    "stickyMac": false,
    "violationActive": false,
    "violationCount": 0
};
function makePort(id, name, extra = {}) {
    const p = {
        id, name, ...PORT_DEFAULTS, allowedVlans: [], portSecurity: { ...SECURITY_DEFAULTS, secureMacs: [] }, ...extra
    };
    if (p.type !== 'ethernet') {
        delete p.vlan;
        delete p.nativeVlan;
    }
    return p;
}
function createDevice(type) {
    const defaults = DEVICE_DEFAULTS[type];
    const d = structuredClone({ ...COMMON_DEVICE, ...defaults });
    if (type === 'router') {
        d.ports = Array.from({ length: 3 }, (_, i) => makePort('gi0/0/' + i, 'GigabitEthernet0/0/' + i, { adminStatus: 'down', ...(i < 2 ? { dhcpReleased: false, ipMode: 'static', dhcpServer: null, dnsSuffix: null } : {}) }));
        d.ports.push(makePort('console', 'Console', { type: 'console' }));
    }
    else if (type === 'switch') {
        const extra = { stpRole: 'DESIGNATED' };
        d.ports = Array.from({ length: 24 }, (_, i) => makePort('fa0/' + (i + 1), 'FastEthernet0/' + (i + 1), extra));
        for (let i = 1; i <= 2; i++)
            d.ports.push(makePort('gi0/' + i, 'GigabitEthernet0/' + i, extra));
        d.ports.push(makePort('console', 'Console', { ...extra, type: 'console' }));
    }
    else
        d.ports = [makePort('fa0', 'FastEthernet0'), makePort('rs232', "RS-232", { type: "rs232" })];
    return d;
}

const CABLE = {
    "bandwidth": 100, "latencyMs": 0.18, "jitterMs": 0.05, "packetLossPercent": 0, "duplex": "full", "mtu": 1500
};
function uuid() {
    // randomUUID requires a secure context; retain the existing non-security ID fallback.
    return globalThis.crypto?.randomUUID?.() || 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
        const r = Math.random() * 16 | 0;
        return (c === 'x' ? r : (r & 3 | 8)).toString(16);
    });
}
const mac = () => [2, ...Array.from({ length: 5 }, () => Math.random() * 256 | 0)].map(x => x.toString(16).padStart(2, '0')).join(':').toUpperCase();
const normalizeMac = s => { let v = String(s || '').replace(/[^0-9a-f]/gi, ''); return v.length === 12 ? v.match(/../g).join(':').toUpperCase() : null; };
const addr = s => { let a = String(s || '').trim(); return /^(\d{1,3}\.){3}\d{1,3}$/.test(a) && a.split('.').every(x => +x <= 255) && a !== '0.0.0.0' ? a : null; };
const truth = v => v !== false && String(v).toLowerCase() !== 'false' && v !== 0 && v !== '0';
function usableCoordinates(coords) {
    const cells = new Map(), distance = 65;
    for (const c of coords) {
        if (!record(c) || !['x', 'y'].every(k => (typeof c[k] === 'number' || typeof c[k] === 'string' && c[k].trim()) && Number.isFinite(+c[k]) && Math.abs(+c[k]) <= 1e7))
            return false;
        const x = Math.floor(c.x / distance), y = Math.floor(c.y / distance);
        for (let dx = -1; dx <= 1; dx++)
            for (let dy = -1; dy <= 1; dy++)
                for (const other of cells.get((x + dx) + ',' + (y + dy)) || []) {
                    if (Math.hypot(c.x - other.x, c.y - other.y) < distance)
                        return false;
                }
        const k = x + ',' + y;
        let cell = cells.get(k);
        if (!cell)
            cells.set(k, cell = []);
        cell.push(c);
    }
    return true;
}
function diagnosticCommand(line) {
    return /(?:^|\s)(?:username|password|secret|community|key|key-string|key-chain|authentication-key|authentication|auth|priv|pre-shared-key|crypto|snmp-server|tacacs-server|radius-server|tacacs|radius|ppp|chap|pap|token|credential)(?:\s|$)/i.test(line)
        ? '[sensitive command redacted]' : line;
}
function parseConfiguration(source) {
    const cfg = Array.isArray(source.config) ? source.config : typeof source.config === 'string' ? source.config.split(/\r?\n/) : [];
    const globalCommands = [];
    const ifs = new Map();
    let current = null;
    for (const raw of cfg) {
        if (raw.length > 16384) throw Error('Configuration line exceeds safety limit.');
        const line = raw.trim();
        if (/^(ip route |ipv6 route |router |ip dhcp |ip access-list |access-list |ip nat |username |enable secret |ip default-gateway |aaa |crypto |snmp-server )/i.test(line))
            globalCommands.push(line);
        if (/^interface\s+/i.test(line)) {
            current = norm(line.replace(/^interface\s+/i, ''));
            ifs.set(current, []);
        }
        else if (line === '!' || line === 'end' || /^(router|line|ip access-list|vlan)\s/i.test(line)) {
            current = null;
        }
        else if (current)
            ifs.get(current).push(line);
    }
    return { globalCommands, ifs };
}
// Preserve numeric Port_N order without sorting already ordered input.
let portCollator;
function orderedPorts(ports) {
    const entries = Object.entries(ports || {});
    if (entries.length < 2)
        return entries;
    portCollator ??= new Intl.Collator(undefined, { numeric: true });
    const compare = (a, b) => portCollator.compare(a[0], b[0]);
    for (let i = 1; i < entries.length; i++) {
        if (compare(entries[i - 1], entries[i]) > 0)
            return entries.sort(compare);
    }
    return entries;
}
function matchPhysicalPorts(name, s, t, ifs, warn) {
    const sourceNames = new Map();
    const groups = { gi: [], fa: [], se: [], eth: [] };
    for (const k of ifs.keys()) {
        let g = Object.keys(groups).find(x => k.startsWith(x));
        if (g && !k.includes('.'))
            groups[g].push(k);
    }
    // Physical port records often carry generic Port_N names. Match by media and order only when the counts agree.
    const rawPorts = orderedPorts(s.ports);
    const rawGroups = { gi: [], fa: [], se: [], eth: [] };
    for (const [key, p] of rawPorts) {
        if (!p || typeof p !== 'object')
            continue;
        let explicit = norm(p.Name || key);
        if (/^(gi|fa|se|eth)\d/.test(explicit)) {
            sourceNames.set(explicit, p);
            continue;
        }
        let g = /serial/i.test(p.Type) ? 'se' : /gigabit/i.test(p.Type) ? 'gi' : /fastethernet/i.test(p.Type) ? 'fa' : /ethernet/i.test(p.Type) ? 'eth' : null;
        if (g)
            rawGroups[g].push(p);
        else if (p.Ip || p.Subnet)
            warn(`${name}: address on unsupported ${key} was not copied.`);
    }
    for (const g of Object.keys(rawGroups)) {
        let names = groups[g];
        if (t === 'enddevice' && g === 'fa' && !names.length)
            names = ['fa0'];
        if (t === 'enddevice' && g === 'gi' && !names.length)
            names = ['gi0'];
        if (names.length === rawGroups[g].length)
            names.forEach((k, i) => sourceNames.set(k, rawGroups[g][i]));
        else if (rawGroups[g].length)
            warn(`${name}: ${g} port records could not be matched unambiguously; using CLI and named links only.`);
    }
    return sourceNames;
}
function mapInterfaces(name, d, t, ifs, sourceNames, linkedPorts, opts, warn) {
    const map = new Map();
    const wanted = new Set([...ifs.keys(), ...sourceNames.keys(), ...linkedPorts]);
    const used = new Set(), portIndex = new Map();
    for (const p of d.ports) {
        portIndex.set(p.id, p);
        if (p.type === 'rs232')
            portIndex.set('rs-232', p);
    }
    // Reserve Ethernet interfaces before translating serial connections.
    for (const k of wanted) {
        if (k.startsWith('se') || k.includes('.') || k.startsWith('vlan'))
            continue;
        let p = portIndex.get(k);
        if (!p && t === 'router' && /^gi0\/[012]$/.test(k))
            p = portIndex.get('gi0/0/' + k.at(-1));
        if (!p && t === 'enddevice' && /^(fa|gi|eth)0$/.test(k))
            p = portIndex.get('fa0');
        if (p && !used.has(p.id)) {
            map.set(k, p);
            used.add(p.id);
        }
    }
    for (const k of wanted) {
        if (!k.startsWith('se') || t !== 'router' || opts.serial === false)
            continue;
        const isLinked = linkedPorts.has(k);
        const configured = (ifs.get(k) || []).some(x => /^ip address \d|^no shutdown/i.test(x));
        if (!isLinked && !configured)
            continue;
        const p = d.ports.find(p => p.type === 'ethernet' && !used.has(p.id));
        if (p) {
            map.set(k, p);
            used.add(p.id);
            warn(`${name}: ${k} mapped to ${p.name} (Ethernet instead of serial).`);
        }
    }
    return map;
}
function applyInterfaces(name, s, t, ifs, sourceNames, map, warn) {
    for (const [k, p] of map) {
        const src = sourceNames.get(k) || {}, lines = ifs.get(k) || [];
        p.mac = normalizeMac(src.Mac) || '';
        p.ip = addr(src.Ip);
        p.subnet = addr(src.Subnet);
        if (src.Power !== undefined)
            p.adminStatus = truth(src.Power) ? 'up' : 'down';
        for (const line of lines) {
            let m;
            if ((m = line.match(/^ip address (\S+) (\S+)$/i))) {
                p.ip = addr(m[1]);
                p.subnet = addr(m[2]);
            }
            else if (line === 'no ip address') {
                p.ip = p.subnet = null;
            }
            else if (line === 'shutdown')
                p.adminStatus = 'down';
            else if (line === 'no shutdown')
                p.adminStatus = 'up';
            else if ((m = line.match(/^switchport access vlan (\d+)$/i)))
                { if (+m[1] >= 1 && +m[1] <= 4094) p.vlan = +m[1]; else warn(`${name} ${k}: invalid access VLAN not copied.`); }
            else if ((m = line.match(/^switchport mode (access|trunk)$/i)))
                p.switchportMode = m[1];
            else if ((m = line.match(/^switchport trunk native vlan (\d+)$/i)))
                { if (+m[1] >= 1 && +m[1] <= 4094) p.nativeVlan = +m[1]; else warn(`${name} ${k}: invalid native VLAN not copied.`); }
            else if ((m = line.match(/^ip address dhcp$/i))) {
                p.ipMode = 'dhcp';
                p.ip = p.subnet = null;
            }
            else if (!/^(duplex auto|speed auto|clock rate \d+)$/i.test(line))
                warn(`${name} ${k}: command not converted: ${diagnosticCommand(line)}`);
        }
        if (t === 'enddevice') {
            const gw = addr(src.Gateway || src.DefaultGateway || s.gateway || s.defaultGateway || s.DefaultGateway);
            if (gw)
                p.gateway = gw;
            if (String(src.Dhcp).toLowerCase() === 'true')
                p.ipMode = 'dhcp';
        }
    }
}
// Translate one device using only its own configuration and indexed link endpoints.
function translateDevice(name, s, linkedPorts, opts, warn) {
    let substituted = false;
    if (!s || typeof s !== 'object') {
        warn(`${name}: invalid device skipped`);
        return null;
    }
    const type = String(s.type || '').toLowerCase(), model = String(s.model || '');
    const t = type === 'router' ? 'router' : type === 'switch' ? 'switch' : type === 'pc' || model.toLowerCase() === 'pc-pt' ? 'enddevice' : null;
    if (!t) {
        warn(`${name}: unsupported ${s.type || model || 'device'} omitted.`);
        return null;
    }
    const d = createDevice(t);
    d.id = uuid();
    d.hostname = name;
    d.powered = truth(s.power);
    if (t === 'router' && !['4331', 'ISR4331'].includes(model) || t === 'switch' && model !== '2960-24TT') {
        warn(`${name}: ${model || s.type} replaced by ${d.model}.`);
        substituted = true;
    }
    const { globalCommands, ifs } = parseConfiguration(s);
    const sourceNames = matchPhysicalPorts(name, s, t, ifs, warn);
    const map = mapInterfaces(name, d, t, ifs, sourceNames, linkedPorts, opts, warn);
    applyInterfaces(name, s, t, ifs, sourceNames, map, warn);
    for (const p of d.ports)
        if (!p.mac)
            p.mac = mac();
    if (t === 'switch') {
        for (const v of s.vlans || []) {
            const id = Number(v.id);
            if (Number.isInteger(id) && id >= 1 && id <= 4094 && ![1002, 1003, 1004, 1005].includes(id))
                d.vlanDatabase[id] = { name: String(v.name || 'VLAN' + id) };
        }
        d.config.stpRootBridgeId = d.id;
        d.config.stpRootBridgeMac = d.ports[0].mac;
    }
    for (const [k, lines] of ifs) {
        if (!map.has(k) && lines.some(x => !/^(no ip address|shutdown|duplex auto|speed auto|clock rate \d+)$/i.test(x)))
            warn(`${name}: configuration on ${k} not converted.`);
    }
    for (const line of globalCommands)
        warn(`${name}: global command not converted: ${diagnosticCommand(line)}`);
    return { device: d, ports: map, substituted };
}
// Resolve each connection once; reject conflicting or unsupported ports.
const linkLabel = l => `${l.FromDevice} ${l.FromPort} → ${l.ToDevice} ${l.ToPort}`;
function connectNetwork(links, byName, maps, warn) {
    const connections = [];
    let omitted = 0;
    const busy = new Set();
    for (const l of links) {
        const a = byName.get(l.FromDevice), b = byName.get(l.ToDevice), ap = maps.get(l.FromDevice)?.get(l.a), bp = maps.get(l.ToDevice)?.get(l.b);
        if (!a || !b || !ap || !bp || ap.type !== 'ethernet' || bp.type !== 'ethernet') {
            warn(`Link omitted: ${linkLabel(l)} (unsupported endpoint).`);
            omitted++;
            continue;
        }
        const ak = a.id + '/' + ap.id, bk = b.id + '/' + bp.id;
        if (ak === bk || busy.has(ak) || busy.has(bk)) {
            warn(`Link omitted: ${linkLabel(l)} (port already occupied).`);
            omitted++;
            continue;
        }
        busy.add(ak);
        busy.add(bk);
        const status = a.powered && b.powered && ap.adminStatus === 'up' && bp.adminStatus === 'up' ? 'up' : 'down';
        ap.status = bp.status = status;
        connections.push({
            id: uuid(), type: 'straight', sourceDeviceId: a.id, sourcePortId: ap.id, targetDeviceId: b.id, targetPortId: bp.id, status, characteristics: { ...CABLE }
        });
    }
    return { connections, omitted };
}
// Coordinates are cold until the layout stage; retain source placement when usable.
function layoutNetwork(devices, sourceDevices, opts, warn) {
    const coords = opts.layout === 'grid' ? null : devices.map(d => sourceDevices.get(d.hostname).coordinates);
    const valid = coords && usableCoordinates(coords);
    if (opts.layout !== 'grid' && valid) {
        let minX = Math.min(...coords.map(c => +c.x)), minY = Math.min(...coords.map(c => +c.y));
        devices.forEach((d, i) => { d.x = Math.round(coords[i].x - minX + 35); d.y = Math.round(coords[i].y - minY + 35); });
    }
    else {
        if (opts.layout !== 'grid')
            warn('Original coordinates overlap or are missing; topology automatically rearranged.');
        const groups = { router: [], switch: [], enddevice: [] };
        for (const d of devices)
            groups[d.type].push(d);
        const rows = Object.values(groups).filter(a => a.length);
        let max = Math.max(...rows.map(a => a.length));
        rows.forEach((row, j) => row.forEach((d, i) => { d.x = Math.round(35 + (max - row.length) * 65 + i * 130); d.y = 35 + j * 140; }));
    }
}
function translateNetwork(graph, opts = { serial: true, layout: 'auto' }) {
    const { devices: entries, links, linked } = graph;
    const warnings = graph.warnings.slice(), devices = [], byName = new Map(), maps = new Map(), counters = {}, notes = [];
    let skipped = 0, substitutions = 0;
    const warn = s => warnings.push(s);
    for (const [name, s] of entries) {
        const translated = translateDevice(name, s, linked.get(name) || EMPTY_PORTS, opts, warn);
        if (!translated) {
            skipped++;
            continue;
        }
        const { device: d, ports, substituted } = translated;
        if (substituted)
            substitutions++;
        if (s.notes)
            notes.push(`${name}: ${s.notes}`);
        counters[d.modelId] = (counters[d.modelId] || 0) + 1;
        devices.push(d);
        byName.set(name, d);
        maps.set(name, ports);
    }
    if (!devices.length)
        throw Error('No supported devices found. This version supports routers, switches and PC-PT computers only.');
    const { connections, omitted } = connectNetwork(links, byName, maps, warn);
    layoutNetwork(devices, graph.devices, opts, warn);
    for (const note of graph.notes)
        notes.push(note);
    const name = graph.filename.replace(/\.(pkt|pka|json)$/i, '').trim(), now = new Date().toISOString();
    const output = { schemaVersion: '1.0', metadata: {
            name, version: '1.0', description: notes.join('\n\n'), createdAt: now, updatedAt: now, exportedAt: now
        }, topology: {
            devices, connections, wirelessConnections: [], deviceCounters: counters, currentView: 'logical', zoom: 1, panOffset: { x: 0, y: 0 }
        } };
    return {
        output, warnings, notes, stats: {
            devices: devices.length, links: connections.length, skipped, omitted, substitutions
        }, filename: name.replace(/[^a-z0-9._ -]/gi, '_').slice(0, 200) + '-NetLab.json'
    };
}

// ZIP store (no compression). CRC is computed during archive preparation.
const encoder = new TextEncoder();
let crcTable;
function updateCRC(crc, bytes) {
    if (!crcTable) {
        crcTable = new Uint32Array(256);
        for (let i = 0; i < 256; i++) {
            let c = i;
            for (let j = 0; j < 8; j++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
            crcTable[i] = c;
        }
    }
    for (let i = 0; i < bytes.length; i++) crc = crcTable[(crc ^ bytes[i]) & 255] ^ (crc >>> 8);
    return crc;
}
async function blobCRC(blob, isCurrent = () => true) {
    let crc = 0xffffffff;
    const reader = blob.stream().getReader();
    try {
        for (;;) {
            if (!isCurrent()) { await reader.cancel(); throw Error('ZIP preparation cancelled.'); }
            const { done, value } = await reader.read();
            if (done) return (crc ^ 0xffffffff) >>> 0;
            crc = updateCRC(crc, value);
        }
    } finally {
        reader.releaseLock();
    }
}
function zipHeader(signature, length, name) {
    const bytes = new Uint8Array(length + name.length);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, signature, true);
    bytes.set(name, length);
    return { bytes, view };
}
async function makeZip(entries, isCurrent = () => true) {
    const local = [], central = [];
    let offset = 0, centralSize = 0;
    const date = new Date();
    const dosDate = ((Math.max(1980, date.getFullYear()) - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
    const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
    for (const entry of entries) {
        const name = encoder.encode(entry.name), size = entry.blob.size;
        if (offset + 30 + name.length + size > 0xffffffff || name.length > 65535) throw Error('ZIP exceeds its supported size.');
        const crc = await blobCRC(entry.blob, isCurrent);
        const { bytes: header, view: h } = zipHeader(0x04034b50, 30, name);
        h.setUint16(4, 20, true);
        h.setUint16(6, 0x800, true); // UTF-8 names
        h.setUint16(10, dosTime, true);
        h.setUint16(12, dosDate, true);
        h.setUint32(14, crc, true);
        h.setUint32(18, size, true);
        h.setUint32(22, size, true);
        h.setUint16(26, name.length, true);
        local.push(header, entry.blob);
        const { bytes: directory, view: d } = zipHeader(0x02014b50, 46, name);
        d.setUint16(4, 20, true);
        d.setUint16(6, 20, true);
        d.setUint16(8, 0x800, true);
        d.setUint16(12, dosTime, true);
        d.setUint16(14, dosDate, true);
        d.setUint32(16, crc, true);
        d.setUint32(20, size, true);
        d.setUint32(24, size, true);
        d.setUint16(28, name.length, true);
        d.setUint32(42, offset, true);
        central.push(directory);
        centralSize += directory.length;
        offset += header.length + size;
    }
    if (offset + centralSize + 22 > 0xffffffff) throw Error('ZIP exceeds its supported size.');
    const end = new Uint8Array(22), view = new DataView(end.buffer);
    view.setUint32(0, 0x06054b50, true);
    view.setUint16(8, entries.length, true);
    view.setUint16(10, entries.length, true);
    view.setUint32(12, centralSize, true);
    view.setUint32(16, offset, true);
    return new Blob([...local, ...central, end], { type: 'application/zip' });
}

const MAX_FILES = 12;
const BATCH_OUTPUT_LIMIT = 128 * 1024 * 1024;

function uniqueName(name, used) {
    let candidate = name, suffix = 2;
    while (used.has(candidate.toLowerCase())) candidate = name.replace(/\.json$/i, ` (${suffix++}).json`);
    used.add(candidate.toLowerCase());
    return candidate;
}

// Retain just the geometry, labels and edge indices needed for an optional preview.
function previewData(topology) {
    const index = new Map();
    const devices = topology.devices.map((device, i) => {
        index.set(device.id, i);
        const { x, y, type, hostname } = device;
        return { x, y, type, hostname };
    });
    const links = topology.connections.map(link => [index.get(link.sourceDeviceId), index.get(link.targetDeviceId), link.status === 'up']);
    return { devices, links };
}
async function readNetwork(file) {
    if (!file.size || file.size > PKT_LIMIT) throw Error('Input exceeds the 16 MiB safety limit or is empty.');
    if (/\.p(?:kt|ka)$/i.test(file.name)) {
        return extractPktNetwork(await decodePkt(new Uint8Array(await file.arrayBuffer())), file.name);
    }
    return indexNetwork(JSON.parse((await file.text()).replace(/^\uFEFF/, '')), file.name);
}
async function processOne(file, opts, used, remaining = BATCH_OUTPUT_LIMIT) {
    const result = translateNetwork(await readNetwork(file), opts);
    const blob = new Blob([JSON.stringify(result.output)], { type: 'application/json' });
    if (blob.size > remaining) throw Error('Batch output limit (128 MiB) exceeded. Convert this file in a smaller batch.');
    return {
        name: uniqueName(result.filename, used), blob,
        stats: result.stats, warnings: result.warnings, notes: result.notes,
        preview: previewData(result.output.topology)
    };
}

const elements = new Map();
function $(id) {
    if (!elements.has(id)) elements.set(id, document.getElementById(id));
    return elements.get(id);
}
function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
}
function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1048576).toFixed(1) + ' MB';
}
const stateLabel = { ready: 'Ready', working: 'Processing…', done: 'Converted', failed: 'Failed' };
function updateRow(item, state, message = '') {
    item.state = state;
    item.message = message;
    item.statusNode.textContent = `${item.sizeLabel} · ${stateLabel[state]}${message ? ' · ' + message : ''}`;
    item.statusNode.className = 'filestate ' + (state === 'failed' ? 'bad' : state === 'done' ? 'ok' : '');
}
function createRow(item) {
    const li = node('li', undefined, 'fileitem');
    const row = node('div', undefined, 'filerow');
    const info = node('div', undefined, 'fileinfo');
    item.statusNode = node('div', undefined, 'filestate');
    item.removeButton = node('button', '✕', 'ghost icon');
    item.removeButton.type = 'button';
    item.removeButton.dataset.remove = item.id;
    item.removeButton.setAttribute('aria-label', 'Remove ' + item.file.name);
    info.append(node('div', item.file.name, 'filename'), item.statusNode);
    row.append(node('span', /\.json$/i.test(item.file.name) ? '{}' : 'PT', 'fileicon'), info, item.removeButton);
    li.append(row);
    item.row = li;
    updateRow(item, 'ready');
    return li;
}
function previewSvg({ devices, links }) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.classList.add('preview');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Converted network topology');
    const w = Math.max(...devices.map(d => d.x)) + 100;
    const h = Math.max(...devices.map(d => d.y)) + 105;
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    function draw(tag, attrs, text) {
        const element = document.createElementNS(ns, tag);
        for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, value);
        if (text !== undefined) element.textContent = text;
        svg.append(element);
    }
    for (const [from, to, up] of links) {
        const a = devices[from], b = devices[to];
        draw('line', { x1: a.x + 30, y1: a.y + 30, x2: b.x + 30, y2: b.y + 30, stroke: up ? '#38a98b' : '#8999b1', 'stroke-width': 2, 'stroke-dasharray': up ? 'none' : '5 4' });
    }
    for (const d of devices) {
        const router = d.type === 'router', sw = d.type === 'switch';
        draw('rect', { x: d.x, y: d.y, width: 60, height: 52, rx: router ? 18 : 8, fill: router ? '#5278c7' : sw ? '#237e79' : '#66758c' });
        draw('text', { x: d.x + 30, y: d.y + 32, fill: '#fff', 'font-size': 14, 'font-weight': 700, 'text-anchor': 'middle' }, router ? 'R' : sw ? 'SW' : 'PC');
        draw('text', { x: d.x + 30, y: d.y + 69, fill: 'currentColor', 'font-size': 12, 'text-anchor': 'middle' }, d.hostname);
    }
    return svg;
}
// One delivery policy for JSON, ZIP and reports. Probe APIs, not browser brands.
const embedded = window.top !== window;
const deliveryCapabilities = {
    picker: window.isSecureContext && !embedded && typeof window.showSaveFilePicker === 'function',
    share: typeof navigator.share === 'function' && typeof navigator.canShare === 'function',
    download: 'download' in document.createElement('a')
};
function shareMethod({ name, blob }) {
    if (!deliveryCapabilities.share) return;
    try {
        const data = { files: [new File([blob], name, { type: blob.type })] };
        if (navigator.canShare(data)) return {
            label: 'Share / Save to Files', run: () => navigator.share(data),
            success: 'Share request completed; check your chosen destination.'
        };
    } catch { /* This payload or context does not support file sharing. */ }
}
async function saveFile({ name, blob }) {
    const handle = await window.showSaveFilePicker({ suggestedName: name });
    const writer = await handle.createWritable();
    try {
        await writer.write(blob);
        await writer.close();
    } catch (error) {
        try { await writer.abort(); } catch { /* Preserve the original error. */ }
        throw error;
    }
}
function exportFeedback(message = '') {
    const element = node('p', message, 'status');
    element.setAttribute('role', 'status');
    element.hidden = !message;
    return element;
}
function fileDelivery(entry, label, primary = false) {
    const { name, blob } = entry;
    const group = node('div', undefined, 'delivery');
    const actions = node('div', undefined, primary ? '' : 'actions');
    const feedback = exportFeedback();
    const report = message => { feedback.textContent = `${name}: ${message}`; feedback.hidden = false; };
    const recovery = name.endsWith('.zip') ? 'Export individual files instead.'
        : name.endsWith('.json') ? 'Use Raw JSON / copy fallback in the file details.'
        : 'Notices and notes remain in the file details.';
    const link = node('a', label, `action ${primary ? 'primary full' : 'small'}`);
    try {
        link.href = URL.createObjectURL(blob);
        urls.add(link.href);
        link.target = '_blank';
        link.rel = 'noopener';
        if (deliveryCapabilities.download) link.download = name;
        else link.textContent = 'Open file';
        link.onclick = () => report(deliveryCapabilities.download
            ? 'Download requested. Check Downloads or your configured location.'
            : 'Open requested. Use your browser’s save or share controls.');
        actions.append(link);
    } catch { report('Download link unavailable in this context.'); }
    let method = deliveryCapabilities.picker ? {
        label: 'Save as…', run: () => saveFile(entry), success: 'Saved successfully.', picker: true
    } : shareMethod(entry);
    if (method) {
        const button = node('button', method.label, primary ? 'full' : 'small');
        button.type = 'button';
        button.onclick = async () => {
            button.disabled = true;
            report('Waiting for your device…');
            try {
                await method.run(); // Invoke native UI directly from the user gesture.
                report(method.success);
            } catch (error) {
                const cancelled = error.name === 'AbortError';
                // A failed write is not evidence that the picker is unavailable.
                if (method.picker && (error.name === 'SecurityError' || error.name === 'NotSupportedError')) {
                    method = shareMethod(entry) || method;
                    button.textContent = method.label;
                }
                report(cancelled ? 'Cancelled or interrupted. File still ready.'
                    : `Unable to complete export (${error.message || error.name}). File still ready. Retry${actions.childElementCount > 1 ? ' or try another option.' : '. ' + recovery}`);
            } finally { button.disabled = false; }
        };
        actions.append(button);
    }
    if (!actions.childElementCount) report(`No export method available here. ${recovery} Or open the hosted page in a full browser.`);
    else if (primary && feedback.hidden) report(`Ready (${formatSize(blob.size)}). Choose an export option.`);
    group.append(actions, feedback);
    return group;
}
function onFirstOpen(details, render) {
    details.addEventListener('toggle', function opened() {
        if (!details.open) return;
        details.removeEventListener('toggle', opened);
        render();
    });
}
function createResultRow(output, individual, generationIsCurrent) {
    const li = node('li', undefined, 'fileitem');
    li.append(node('div', output.name, 'filename'), node('div', `${output.stats.devices} devices · ${output.stats.links} links · ${output.warnings.length} notices`, 'filestate ' + (output.warnings.length ? 'warn' : 'ok')));
    if (individual) li.append(fileDelivery(output, 'Download JSON'));
    const detail = node('details', undefined, 'filedetail');
    detail.append(node('summary', 'Notices, notes & preview'));
    onFirstOpen(detail, () => {
        if (!generationIsCurrent()) return;
        const notices = output.warnings.join('\n'), notes = output.notes.join('\n\n');
        detail.append(node('strong', 'Conversion notices'), node('pre', notices || 'No conversion notices.'), node('strong', 'Original notes'), node('pre', notes || 'No notes found.'));
        const text = `Conversion report\n${JSON.stringify(output.stats, null, 2)}\n\nNotices\n${notices}\n\nOriginal notes\n${notes}`;
        const report = fileDelivery({ name: output.name.replace(/\.json$/, '-report.txt'), blob: new Blob([text], { type: 'text/plain' }) }, 'Download report');
        const show = node('button', 'Show topology', 'small');
        show.onclick = () => show.replaceWith(previewSvg(output.preview));
        const raw = node('details');
        raw.append(node('summary', 'Raw JSON / copy fallback'));
        onFirstOpen(raw, async () => {
            try {
                const text = await output.blob.text();
                if (!generationIsCurrent()) return;
                const area = node('textarea');
                area.readOnly = true;
                area.value = text;
                const copy = node('button', 'Copy JSON', 'small');
                copy.onclick = async () => {
                    try { await navigator.clipboard.writeText(area.value); copy.textContent = 'Copied'; }
                    catch { area.focus(); area.select(); copy.textContent = 'Select and copy manually'; }
                };
                raw.append(area, copy);
            } catch { if (generationIsCurrent()) raw.append(node('p', 'JSON preview unavailable.')); }
        });
        detail.append(report, show, raw);
    });
    li.append(detail);
    return li;
}

// One application state; only user actions and conversion completion update the view.
let queue = [], outputs = [], running = false, nextId = 0, generation = 0;
const urls = new Set();
function notice(message = '') {
    $('notice').textContent = message;
    $('notice').hidden = !message;
}
function status(message) { $('status').textContent = message; }
function clearOutputs() {
    generation++;
    for (const url of urls) URL.revokeObjectURL(url);
    urls.clear();
    outputs = [];
    $('result').hidden = true;
    $('exportActions').replaceChildren();
    $('results').replaceChildren();
    $('conversionErrors').replaceChildren();
    $('resultDetails').open = false;
    $('downloadHelp').hidden = true;
    $('progress').hidden = true;
}
function resetStates() {
    clearOutputs();
    for (const item of queue) if (item.state !== 'ready') updateRow(item, 'ready');
}
function syncControls() {
    const count = queue.length;
    $('pick').disabled = running || count >= MAX_FILES;
    $('file').disabled = running;
    $('clear').disabled = running;
    $('settings').disabled = running;
    $('convert').disabled = running || !count;
    $('convert').textContent = running ? 'Converting…' : count > 1 ? `Convert ${count} files` : 'Convert to NetLab';
    $('queue').hidden = !count;
    $('queueCount').textContent = `${count} / ${MAX_FILES}`;
}
function addFiles(files) {
    if (running) return;
    const errors = [], rows = document.createDocumentFragment();
    let added = 0;
    for (const file of files) {
        if (queue.length >= MAX_FILES) { errors.push('Batch limit reached. Extra files were not added.'); break; }
        if (!/\.(pkt|pka|json)$/i.test(file.name)) { errors.push(`${file.name}: select a .pkt, .pka or .json file.`); continue; }
        if (!file.size || file.size > PKT_LIMIT) { errors.push(`${file.name}: file must be between 1 byte and 16 MiB.`); continue; }
        const item = { id: String(++nextId), file, sizeLabel: formatSize(file.size) };
        queue.push(item);
        rows.append(createRow(item));
        added++;
    }
    if (added) {
        resetStates();
        $('files').append(rows);
        syncControls();
        status('Ready to convert.');
    }
    notice(errors.join(' '));
}
$('files').onclick = event => {
    const button = event.target.closest('[data-remove]');
    if (running || !button) return;
    const index = queue.findIndex(item => item.id === button.dataset.remove);
    if (index < 0) return;
    queue[index].row.remove();
    queue.splice(index, 1);
    resetStates();
    notice();
    syncControls();
    status(queue.length ? 'Ready to convert.' : 'Select a file to get started.');
};
function clearAll() {
    if (running) return;
    queue = [];
    clearOutputs();
    $('files').replaceChildren();
    notice();
    syncControls();
    status('Select a file to get started.');
}
function renderResults() {
    const count = outputs.length, failed = queue.length - count, revision = generation;
    const isCurrent = () => generation === revision;
    $('result').hidden = false;
    $('resultTitle').textContent = count ? (failed ? 'Batch completed with errors' : 'Conversion complete') : 'No files converted';
    $('resultSummary').textContent = `${count} converted successfully · ${failed} failed · ${queue.length} total. ${count ? 'Only successful files can be exported.' : 'No downloads available.'}`;
    const primary = $('exportActions'), help = $('downloadHelp');
    help.hidden = !count;
    if (count) help.textContent = 'Your device controls download locations. Ordinary downloads and sharing do not confirm a filesystem write. If saving is blocked' +
        (embedded ? ' in this embedded view' : ' here') + ', try another available export option or open the hosted page in a full browser. Raw JSON is available under each file’s details.';
    const batch = queue.length > 1;
    if (!batch && count) primary.append(fileDelivery(outputs[0], 'Download NetLab JSON', true));
    if (batch) {
        const download = node('button', 'Download All', 'primary full');
        download.disabled = true;
        const feedback = exportFeedback(count ? 'Preparing ZIP…' : 'No successful files to download.');
        primary.append(download, feedback);
        if (count) {
            const entries = outputs;
            // Let the results render before preparing the archive asynchronously.
            const prepare = async () => {
                download.disabled = true;
                download.textContent = 'Download All';
                feedback.textContent = 'Preparing ZIP…';
                try {
                    await yieldToBrowser();
                    if (!isCurrent()) return;
                    const blob = await makeZip(entries, isCurrent);
                    if (!isCurrent()) return;
                    primary.replaceChildren(fileDelivery({ name: 'PT2NetLab-converted.zip', blob }, 'Download All', true));
                } catch (error) {
                    if (!isCurrent()) return;
                    feedback.textContent = `ZIP preparation failed: ${error.message}. Individual files remain ready.`;
                    download.textContent = 'Retry ZIP preparation';
                    download.disabled = false;
                }
            };
            download.onclick = prepare; // Only enabled after a preparation failure.
            void prepare();
        }
    }
    const rows = document.createDocumentFragment(), errors = document.createDocumentFragment();
    let noticeCount = 0;
    for (const output of outputs) {
        noticeCount += output.warnings.length;
        rows.append(createResultRow(output, batch, isCurrent));
    }
    for (const item of queue) if (item.state === 'failed') {
        const row = node('li', undefined, 'fileitem');
        row.append(node('div', item.file.name, 'filename'), node('div', item.message, 'bad'));
        errors.append(row);
    }
    $('noticeCount').textContent = noticeCount;
    $('errorCount').textContent = failed;
    if (!count) rows.append(node('li', 'No successful conversions.', 'subtle'));
    if (!failed) errors.append(node('li', 'No conversion errors.', 'subtle'));
    $('results').append(rows);
    $('conversionErrors').append(errors);
    $('resultDetails').open = true;
}
// Yield to native event scheduling between files. No polling, animation loop or workers.
const yieldToBrowser = () => new Promise(resolve => setTimeout(resolve, 0));
async function convertBatch() {
    if (running || !queue.length) return;
    resetStates();
    running = true;
    notice();
    for (const item of queue) item.removeButton.disabled = true;
    syncControls();
    const options = { serial: $('serial').checked, layout: $('layout').value };
    const usedNames = new Set();
    let remaining = BATCH_OUTPUT_LIMIT;
    const progress = $('progress');
    progress.max = queue.length;
    progress.value = 0;
    progress.hidden = false;
    try {
        for (let i = 0; i < queue.length; i++) {
            const item = queue[i];
            updateRow(item, 'working');
            status(`Converting ${i + 1} of ${queue.length}: ${item.file.name}`);
            await yieldToBrowser();
            try {
                const output = await processOne(item.file, options, usedNames, remaining);
                remaining -= output.blob.size;
                outputs.push(output);
                updateRow(item, 'done', `${output.stats.devices} devices, ${output.stats.links} links`);
            } catch (error) { updateRow(item, 'failed', error.message || String(error)); }
            progress.value = i + 1;
        }
    } finally {
        running = false;
        for (const item of queue) item.removeButton.disabled = false;
        syncControls();
    }
    renderResults();
    status(`Finished: ${outputs.length} of ${queue.length} files converted.`);
}
$('convert').onclick = convertBatch;
$('clear').onclick = $('newBatch').onclick = clearAll;
$('pick').onclick = () => $('file').click();
$('file').onchange = event => { addFiles(event.target.files); event.target.value = ''; };
const drop = $('drop');
function isFileDrag(event) { return event.dataTransfer?.types.includes('Files'); }
document.addEventListener('dragover', event => {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    if (!running && drop.contains(event.target) && !drop.classList.contains('over')) drop.classList.add('over');
});
drop.ondragleave = event => { if (!drop.contains(event.relatedTarget)) drop.classList.remove('over'); };
document.addEventListener('drop', event => {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    drop.classList.remove('over');
    if (drop.contains(event.target)) addFiles(event.dataTransfer.files);
});
$('settings').onclick = () => $('options').showModal();
$('closeSettings').onclick = $('doneSettings').onclick = () => $('options').close();
$('usePaste').onclick = () => {
    const text = $('paste').value;
    if (!text.trim()) return;
    addFiles([new File([text], 'Pasted lab.json', { type: 'application/json' })]);
    $('paste').value = '';
    $('options').close();
};
// CSS handles the initial theme and system changes. JS only handles overrides and accessibility.
const preference = matchMedia('(prefers-color-scheme: dark)');
const theme = document.documentElement.dataset, themeButton = $('theme');
const isDark = () => theme.theme ? theme.theme === 'dark' : preference.matches;
function syncThemeButton() {
    themeButton.setAttribute('aria-pressed', String(isDark()));
}
syncThemeButton();
preference.addEventListener('change', syncThemeButton);
themeButton.onclick = () => {
    theme.theme = isDark() ? 'light' : 'dark';
    syncThemeButton();
};
syncControls();

})();
