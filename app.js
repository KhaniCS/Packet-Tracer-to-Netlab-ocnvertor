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
// Source IDs are resolved once at ingestion. Translation and rendering use the same numeric endpoints.
// Configuration remains in cold source records; geometry is packed for retained previews.
const EMPTY_PORTS = new Set();
function createNetwork(filename) {
    return {
        indices: new Map(), names: [], devices: [], links: [], linked: [], notes: [], shapes: [], visualWarnings: [], visualIncomplete: false, warnings: [], filename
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
    if (network.devices.length >= 500)
        throw Error('Maximum 500 source devices per file.');
    if (network.indices.has(name))
        throw Error('Duplicate device name: ' + name);
    validateDevice(name, source);
    network.indices.set(name, network.devices.length);
    network.names.push(name);
    network.devices.push(source);
}
function addLink(network, from, fromPort, to, toPort) {
    if (network.links.length >= 2000)
        throw Error('Maximum 2,000 links per file.');
    if (![from, fromPort, to, toPort].every(v => textField(v, 1024) && v.trim()))
        throw Error('Invalid cable endpoint.');
    const a = norm(fromPort), b = norm(toPort);
    const u = network.indices.get(from) ?? -1, v = network.indices.get(to) ?? -1;
    network.links.push({ FromDevice: from, FromPort: fromPort, ToDevice: to, ToPort: toPort, a, b, u, v });
    if (u >= 0) (network.linked[u] ||= new Set()).add(a);
    if (v >= 0) (network.linked[v] ||= new Set()).add(b);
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
            if (text) {
                if (field === 'extractionWarnings') network.warnings.push(text);
                else {
                    network.notes.push({text,x:field==='notes'&&scalar(item.x)&&item.x!=null&&item.x!==''?Number(item.x):NaN,y:field==='notes'&&scalar(item.y)&&item.y!=null&&item.y!==''?Number(item.y):NaN});
                }
            }
        }
    }
    network.visualWarnings.push('Decrypted JSON may lack original logical geometry and drawing regions. Use the original PKT/PkA for full spatial context.');
    return network;
}

// XML adapter: shared source graph for translation and original-document rendering.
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
    const cluster = txt(child(child(root,'CLUSTERS'),'ROOTCLUSTER'),'CLUSTERID');
    for (const item of list) {
        const en = child(item, 'ENGINE'), type = child(en, 'TYPE'), name = txt(en, 'NAME'), ref = txt(en, 'SAVE_REF_ID');
        if (!name || !ref || !type)
            throw Error('Device missing required identity fields.');
        if (graph.indices.has(name) || refs.has(ref))
            throw Error('Duplicate device names or references; use JSON fallback.');
        refs.set(ref, name);
        const logical = child(child(item, 'WORKSPACE'), 'LOGICAL'), x = txt(logical, 'X'), y = txt(logical, 'Y'), ports = Object.create(null);
        if (cluster && txt(logical,'DEVCLUSTERID') && txt(logical,'DEVCLUSTERID') !== cluster) graph.visualIncomplete=true;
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
            graph.visualIncomplete=true;
            continue;
        }
        const from = refs.get(txt(c, 'FROM')), to = refs.get(txt(c, 'TO')), p = kids(c, 'PORT').map(x => x.textContent.trim());
        if (!from || !to || p.length !== 2 || !p.every(Boolean))
            throw Error('Cable endpoint could not be resolved; refusing incomplete conversion.');
        addLink(graph, from, p[0], to, p[1]);
    }
    for (const n of root.getElementsByTagName('NOTE')) {
        const text = txt(n, 'TEXT');
        if (text) {
            const x=txt(n,'X'),y=txt(n,'Y');
            graph.notes.push({text,x:x?Number(x):NaN,y:y?Number(y):NaN});
        }
    }
    for(const tag of ['RECTANGLE','ELLIPSE']) {
        for(const item of kids(child(root,tag+'S'),tag)) {
            if(graph.shapes.length>=64){graph.visualIncomplete=true;break;}
            const coords=['TopLeftX','TopLeftY','BottomRightX','BottomRightY'].map(k=>txt(item,k)),[x,y,u,v]=coords.map(Number);
            const color=['Red','Green','Blue'].map(k=>Number(txt(child(item,'Color'),k)));
            if(coords.some(c=>!c)||![x,y,u,v].every(n=>Number.isFinite(n)&&Math.abs(n)<=1e7)||x===u||y===v||!color.every(n=>Number.isFinite(n)&&n>=0&&n<=255)){graph.visualIncomplete=true;continue;}
            const filled=child(item,'Filled');
            graph.shapes.push({ellipse:tag==='ELLIPSE',box:[Math.min(x,u),Math.min(y,v),Math.max(x,u),Math.max(y,v)],color,filled:filled?.textContent.trim()==='1',outlined:filled?.getAttribute('OUTLINED')!=='false'});
        }
    }
    for(const tag of ['LINES','POLYGONS'])if(child(root,tag)?.children.length)graph.visualIncomplete=true;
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
function spatiallySeparated(count,getX,getY,distance){
    const cells=new Map();
    for(let i=0;i<count;i++){
        const px=getX(i),py=getY(i);
        if(!Number.isFinite(px)||!Number.isFinite(py)||Math.abs(px)>1e7||Math.abs(py)>1e7)return false;
        const x=Math.floor(px/distance),y=Math.floor(py/distance);
        for(let dx=-1;dx<=1;dx++)for(let dy=-1;dy<=1;dy++){
            const cell=cells.get((x+dx)+','+(y+dy));
            if(cell)for(const j of cell)if(Math.hypot(px-getX(j),py-getY(j))<distance)return false;
        }
        const key=x+','+y;let cell=cells.get(key);if(!cell)cells.set(key,cell=[]);cell.push(i);
    }
    return true;
}
function usableCoordinates(coords){
    for(const c of coords)if(!record(c)||!['x','y'].every(k=>(typeof c[k]==='number'||typeof c[k]==='string'&&c[k].trim())))return false;
    return spatiallySeparated(coords.length,i=>+coords[i].x,i=>+coords[i].y,65);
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
function connectNetwork(links, byIndex, maps, warn) {
    const connections = [];
    let omitted = 0;
    const busy = new Set();
    for (const l of links) {
        const a = byIndex[l.u], b = byIndex[l.v], ap = maps[l.u]?.get(l.a), bp = maps[l.v]?.get(l.b);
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
function layoutNetwork(devices, coords, opts, warn) {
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
    const warnings = graph.warnings.slice(), devices = [], byIndex = new Array(entries.length), maps = new Array(entries.length), counters = {}, notes = [], coords = opts.layout === 'grid' ? null : [];
    let skipped = 0, substitutions = 0;
    const warn = s => warnings.push(s);
    for (let i = 0; i < entries.length; i++) {
        const name = graph.names[i], s = entries[i];
        const translated = translateDevice(name, s, linked[i] || EMPTY_PORTS, opts, warn);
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
        byIndex[i] = d;
        maps[i] = ports;
        if (coords) coords.push(s.coordinates);
    }
    if (!devices.length)
        throw Error('No supported devices found. This version supports routers, switches and PC-PT computers only.');
    const { connections, omitted } = connectNetwork(links, byIndex, maps, warn);
    layoutNetwork(devices, coords, opts, warn);
    for (const note of graph.notes)
        notes.push(note.text);
    const name = graph.filename.replace(/\.(pkt|pka|json)$/i, '').trim(), now = new Date().toISOString();
    const output = { schemaVersion: '1.0', metadata: {
            name, version: '1.0', description: notes.join('\n\n'), createdAt: now, updatedAt: now, exportedAt: now
        }, topology: {
            devices, connections, wirelessConnections: [], deviceCounters: counters, currentView: 'logical', zoom: 1, panOffset: { x: 0, y: 0 }
        } };
    return {
        output, warnings, stats: {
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

async function readNetwork(file) {
    if (!file.size || file.size > PKT_LIMIT) throw Error('Input exceeds the 16 MiB safety limit or is empty.');
    if (/\.p(?:kt|ka)$/i.test(file.name)) {
        return extractPktNetwork(await decodePkt(new Uint8Array(await file.arrayBuffer())), file.name);
    }
    return indexNetwork(JSON.parse((await file.text()).replace(/^\uFEFF/, '')), file.name);
}
async function processOne(file, opts, used, remaining = BATCH_OUTPUT_LIMIT) {
    const graph = await readNetwork(file);
    const result = translateNetwork(graph, opts);
    for(let i=0;i<graph.devices.length;i++){const d=graph.devices[i];if(d.notes && d.type!=='Power Distribution Device') graph.notes.push({text:`${graph.names[i]}: ${d.notes}`,x:NaN,y:NaN});}
    const preview = graph.notes.length>160 || graph.notes.reduce((n,a)=>n+a.text.length,0)>32000
        ? {title:graph.filename,names:[],links:new Uint16Array(0),notes:[],shapes:[],warnings:['Source notes exceed the detailed diagram safety limit. The original text remains in the exported JSON description.']}
        : sourcePreview(graph);
    const blob = new Blob([JSON.stringify(result.output)], { type: 'application/json' });
    if (blob.size > remaining) throw Error('Batch output limit (128 MiB) exceeded. Convert this file in a smaller batch.');
    return {
        name: uniqueName(result.filename, used), blob,
        stats: result.stats, warnings: result.warnings, preview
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
// Source-document renderer. The graph is parsed once; only compact visual fields
// survive translation. All layout coordinates use source units (not NetLab units).
const DIAGRAM_ART = [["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"],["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"]];
const ART_KINDS = ['Pc','Switch','Router','Server'];
const ART_DIMS = [[87,76],[105,54],[110,76],[57,90],[80,60]];
const ART_SCALE = .41, DIAGRAM_WIDTH = 1000, DIAGRAM_HEIGHT = 650;
const ART_SIZES=ART_DIMS.map(d=>d.map(n=>n*ART_SCALE));
const DIAGRAM_LIMIT = 12 * 1024 * 1024; // RGBA canvas bytes, at most one live canvas.
const validPoint = p => p && p.x!=null && p.y!=null && p.x!=='' && p.y!=='' && Number.isFinite(+p.x) && Number.isFinite(+p.y) && Math.abs(+p.x)<=1e7 && Math.abs(+p.y)<=1e7;
function sourcePreview(graph) {
    const names=[], warnings=graph.visualWarnings.slice(), count=graph.devices.length;
    const indices=new Int16Array(count).fill(-1), x=new Float64Array(count), y=new Float64Array(count), kinds=new Uint8Array(count);
    for(let i=0;i<count;i++) {
        const d=graph.devices[i],name=graph.names[i];
        if(d.type==='Power Distribution Device')continue;
        const k=ART_KINDS.indexOf(d.type),j=names.length,point=validPoint(d.coordinates);
        indices[i]=j;names.push(name);kinds[j]=k<0?4:k;x[j]=point?+d.coordinates.x:NaN;y[j]=point?+d.coordinates.y:NaN;
        if(k<0)warnings.push(`Generic artwork used for ${name} (${d.type}).`);
    }
    const endpoints=new Uint16Array(graph.links.length*2);let length=0;
    for(const l of graph.links){const a=indices[l.u],b=indices[l.v];if(a>=0&&b>=0){endpoints[length++]=a;endpoints[length++]=b;}else warnings.push('A link has no visible source endpoint.');}
    const n=names.length,notes=graph.notes,shapes=graph.shapes;
    const bad=!spatiallySeparated(n,i=>x[i],i=>y[i],12);
    if(bad){const cols=Math.ceil(Math.sqrt(n));for(let i=0;i<n;i++){x[i]=(i%cols)*150;y[i]=Math.floor(i/cols)*130;}warnings.push('Original logical coordinates are missing or overlap. Diagram rearranged; note positions unavailable.');}
    if(graph.visualIncomplete)warnings.push('Source contains drawing elements or clusters that this preview cannot reproduce.');
    return {title:graph.filename.replace(/\.(pkt|pka|json)$/i,''),names,x:x.subarray(0,n),y:y.subarray(0,n),kinds:kinds.subarray(0,n),links:endpoints.subarray(0,length),notes:bad?notes.map(n=>({text:n.text,x:NaN,y:NaN})):notes,shapes:bad?[]:shapes,warnings};
}
const unionBoxes = boxes => {
    let x=Infinity,y=Infinity,u=-Infinity,v=-Infinity;
    for(const b of boxes){x=Math.min(x,b[0]);y=Math.min(y,b[1]);u=Math.max(u,b[2]);v=Math.max(v,b[3]);}
    return [x,y,u,v];
};
const intersects=(a,b,p=0)=>a[0]<b[2]+p&&a[2]>b[0]-p&&a[1]<b[3]+p&&a[3]>b[1]-p;
const contains=(b,x,y,p=0)=>b[0]-p<=x&&x<=b[2]+p&&b[1]-p<=y&&y<=b[3]+p;
function segmentHits(b,l,pad=1.5) {
    const [x,y,u,v]=l, dx=u-x,dy=v-y;
    let lo=0,hi=1;
    for(let i=0;i<4;i++) {
        const p=i===0?-dx:i===1?dx:i===2?-dy:dy;
        const q=i===0?x-b[0]+pad:i===1?b[2]+pad-x:i===2?y-b[1]+pad:b[3]+pad-y;
        if(!p){if(q<0)return false;continue;}
        const t=q/p;if(p<0)lo=Math.max(lo,t);else hi=Math.min(hi,t);
        if(lo>hi)return false;
    }
    return true;
}
function shapeMember(s,x,y) {
    const b=s.box;
    if(!s.ellipse)return contains(b,x,y);
    const rx=(b[2]-b[0])/2,ry=(b[3]-b[1])/2;
    return rx>0&&ry>0&&((x-b[0]-rx)/rx)**2+((y-b[1]-ry)/ry)**2<=1;
}
// One shared alignment pass, bounded by the original three-unit span.
function alignDiagram(x,y,links) {
    for(const [a,b] of [[x,y],[y,x]]) {
        const parents=Int32Array.from(a,(_,i)=>i);
        const root=i=>{while(parents[i]!==i){parents[i]=parents[parents[i]];i=parents[i];}return i;};
        for(let j=0;j<links.length;j+=2){const u=links[j],v=links[j+1];if(Math.abs(a[u]-a[v])<=3&&Math.abs(b[u]-b[v])>3)parents[root(v)]=root(u);}
        const groups=new Map();
        for(let i=0;i<a.length;i++){const k=root(i);if(!groups.has(k))groups.set(k,[]);groups.get(k).push(i);}
        for(const group of groups.values()){
            const values=group.map(i=>a[i]).sort((u,v)=>u-v),n=values.length;
            if(values[n-1]-values[0]<=3){const mid=(values[(n-1)>>1]+values[n>>1])/2;for(const i of group)a[i]=mid;}
        }
    }
}
const FONT_FAMILY='system-ui, sans-serif';
function diagramMetrics(ctx) {
    const cache=new Map();let current='';
    return (text,size,bold=false)=>{
        const font=`${bold?'600 ':''}${size}px ${FONT_FAMILY}`,key=font+'\0'+text;
        if(cache.has(key))return cache.get(key);
        if(current!==font)ctx.font=current=font;
        const w=ctx.measureText(text).width;
        if(cache.size<4096)cache.set(key,w);
        return w;
    };
}
function classifyNotes(notes,extent) {
    const local=[],instructions=[];
    for(const n of notes) {
        const t=n.text, tasks=(t.match(/^\s*\d+[.)]\s*\S/gm)||[]).length;
        const prose=/^\s*(?:\d+[.)]\s+|Goal:|IP Address Plan:|You are given|All devices\/)/m.test(t)||t.split(/\s+/).length>=12;
        if(!validPoint(n)||tasks>=2||(!contains(extent,n.x,n.y,15)&&prose))instructions.push(n);
        else local.push(n); // Ambiguous local prose stays local; never silently discard it.
    }
    instructions.sort((a,b)=>(a.y-b.y||a.x-b.x)||0);
    return [local,instructions];
}
function labelPlacement(names,boxes,lines,shapes,notes,x,y,measure) {
    let work=0;
    const labels=[],obstacles=boxes.concat(lines.map(([a,b,c,d])=>[Math.min(a,c),Math.min(b,d),Math.max(a,c),Math.max(b,d)]));
    function create(text,size,ox,oy,positions,isNote) {
        const rows=text.split(/\r?\n/),w=Math.max(...rows.map(t=>measure(t,size))),h=rows.length*(size+3);
        const candidates=[],seen=new Set();
        for(const [a,b] of positions) {
            const key=a+','+b;if(seen.has(key))continue;seen.add(key);
            if((work+=boxes.length+lines.length+shapes.length+1)>12000000)throw Error('Detailed diagram layout exceeds its work limit. NetLab JSON remains available.');
            const box=[a,b,a+w,b+h];let hit=0,boundary=0;
            for(const d of boxes)if(intersects(box,d,2))hit++;
            for(const line of lines)if(segmentHits(box,line))hit++;
            if(isNote)for(const s of shapes)if(shapeMember(s,ox,oy)!==shapeMember(s,a,b))boundary++;
            candidates.push({box,hit,boundary,cost:hit*10000+boundary*150+Math.hypot(a-ox,b-oy)});
        }
        candidates.sort((a,b)=>a.cost-b.cost);
        labels.push({rows,size,candidates});
    }
    for(let i=0;i<names.length;i++) {
        const name=names[i], b=boxes[i],w=measure(name,12),h=15,ox=x[i]-w/2,oy=b[3]+4;
        create(name,12,ox,oy,[[ox,oy],[b[2]+5,y[i]-h/2],[b[0]-w-5,y[i]-h/2],[ox,b[1]-h-4],[b[2]+5,b[3]+4],[b[0]-w-5,b[3]+4]],false);
    }
    for(const n of notes) {
        const positions=[[n.x,n.y]],rows=n.text.split(/\r?\n/),w=Math.max(...rows.map(t=>measure(t,11))),h=rows.length*14,limit=Math.max(30,Math.min(65,w*.8));
        for(const r of [4,8,12,16,22,30])for(const [dx,dy] of [[r,0],[-r,0],[0,r],[0,-r],[r,r],[-r,r],[r,-r],[-r,-r]])positions.push([n.x+dx,n.y+dy]);
        for(const [a,b,c,d] of obstacles)for(const [xx,yy] of [[a-w-4,n.y],[c+4,n.y],[n.x,b-h-4],[n.x,d+4]])if(Math.hypot(xx-n.x,yy-n.y)<=limit)positions.push([xx,yy]);
        create(n.text,11,n.x,n.y,positions,true);
    }
    let chosen=labels.map(l=>l.candidates[0]);
    function conflicts(items,includeHits=false){for(let i=0;i<items.length;i++){const c=items[i];if(includeHits&&c.hit)return true;for(let j=0;j<i;j++)if(intersects(c.box,items[j].box,2))return true;}return false;}
    if(conflicts(chosen)){
        const order=labels.map((l,i)=>{let valid=0;for(const c of l.candidates)if(!c.hit)valid++;return {i,valid};}).sort((a,b)=>a.valid-b.valid);
        const records=[],ranges=[0];
        for(const {i,valid} of order){let left=valid?48:8;for(const c of labels[i].candidates){if(valid&&c.hit)continue;records.push(c);if(!--left)break;}ranges.push(records.length);}
        const costs=Float64Array.from(records,c=>c.cost),bits=records.map((_,i)=>1n<<BigInt(i));
        const K=32,stages=order.length,parent=new Int32Array(stages*K),pick=new Int32Array(stages*K);
        const rankCost=new Float64Array(K),rankSeq=new Int32Array(K),seen=new Uint32Array(records.length),active=new Uint32Array(records.length);
        let beamCost=new Float64Array(K),beamMask=Array(K).fill(0n),nextCost=new Float64Array(K),nextMask=Array(K).fill(0n),count=1;
        const popcount=n=>{let c=0;while(n){n&=n-1n;c++;}return c;};
        for(let stage=0;stage<stages;stage++){
            const start=ranges[stage],end=ranges[stage+1],span=end-start,stamp=stage+1;let activeCount=0;
            // Visit each live ancestor once; no per-candidate paths or sets.
            for(let i=0;i<count;i++){let k=i;for(let t=stage-1;t>=0;t--){const at=t*K+k,j=pick[at];if(seen[j]!==stamp){seen[j]=stamp;active[activeCount++]=j;}k=parent[at];}}
            const masks=new Array(span);
            for(let j=start;j<end;j++){if((work+=activeCount)>12000000)throw Error('Detailed diagram layout exceeds its work limit. NetLab JSON remains available.');let mask=0n;for(let a=0;a<activeCount;a++){const k=active[a];if(intersects(records[j].box,records[k].box,2))mask|=bits[k];}masks[j-start]=mask;}
            let n=0;
            for(let i=0;i<count;i++)for(let j=0;j<span;j++){
                const cost=beamCost[i]+costs[start+j]+10000*popcount(beamMask[i]&masks[j]);
                // Earlier enumeration wins ties, exactly as stable full sorting did.
                if(n===K&&cost>=rankCost[K-1])continue;
                let lo=0,hi=n;while(lo<hi){const m=(lo+hi)>>1;if(rankCost[m]<=cost)lo=m+1;else hi=m;}
                const last=Math.min(n,K-1);for(let k=last;k>lo;k--){rankCost[k]=rankCost[k-1];rankSeq[k]=rankSeq[k-1];}
                rankCost[lo]=cost;rankSeq[lo]=i*span+j;if(n<K)n++;
            }
            for(let i=0;i<n;i++){const seq=rankSeq[i],k=Math.floor(seq/span),j=start+seq%span,at=stage*K+i;parent[at]=k;pick[at]=j;nextCost[i]=rankCost[i];nextMask[i]=beamMask[k]|bits[j];}
            count=n;[beamCost,nextCost]=[nextCost,beamCost];[beamMask,nextMask]=[nextMask,beamMask];
        }
        chosen=new Array(stages);let k=0;for(let t=stages-1;t>=0;t--){const at=t*K+k;chosen[order[t].i]=records[pick[at]];k=parent[at];}
    }
    const warnings=[];
    if(conflicts(chosen,true))warnings.push('Some labels overlap the topology; original text retained.');
    if(chosen.some(c=>c.boundary))warnings.push('Some labels could not remain inside their original regions.');
    return {labels:labels.map((l,i)=>({rows:l.rows,size:l.size,box:chosen[i].box})),warnings};
}
function wrapDiagram(text,width,size,measure,bold=false) {
    const out=[];let line='';
    for(const word of text.trim().split(/\s+/)) {
        if(!word)continue;
        const next=line?line+' '+word:word;
        if(line&&measure(next,size,bold)>width){out.push(line);line=word;}else line=next;
        // Long unbroken tokens remain readable and cannot extend off canvas.
        if(measure(line,size,bold)>width){let part='';for(const ch of line){if(part&&measure(part+ch,size,bold)>width){out.push(part);part='';}part+=ch;}line=part;}
    }
    if(line)out.push(line);return out;
}
function instructionLayout(notes,measure) {
    const parts=[];
    for(const n of notes){const numbered=/^\s*\d+[.)]\s*\S/m.test(n.text);let cur=[];
        for(const raw of n.text.split(/\r?\n/)){const line=raw.trim();if((!line&&!numbered)||/^\d+[.)]\s*\S/.test(line)){if(cur.length)parts.push(cur);cur=[];}if(line)cur.push(line);}
        if(cur.length)parts.push(cur);
    }
    const wrap=w=>parts.map(p=>p.flatMap(t=>wrapDiagram(t,w,13.3,measure)));
    const height=col=>col.reduce((s,p)=>s+p.length*18,0)+Math.max(0,col.length-1)*4;
    const single=wrap(650);let cols=[single],cw=650,h=height(single),score=h;
    if(parts.length>1){const double=wrap(380),prefix=[0];let split=0;for(const p of double)prefix.push(prefix.at(-1)+p.length*18+4);
        for(let k=1;k<parts.length;k++){const a=prefix[k]-4,b=prefix.at(-1)-prefix[k]-4,s=Math.max(a,b)+.15*Math.abs(a-b)+24;if(s<score){score=s;split=k;cw=380;h=Math.max(a,b);}}
        if(split)cols=[double.slice(0,split),double.slice(split)];
    }
    return {cols,cw,h};
}
function layoutDiagram(model,ctx) {
    const {names,kinds,links,shapes,notes}=model;
    if(!names.length)throw Error(model.warnings.join(' ')||'No visible source devices.');
    if(names.length>120||links.length>600||notes.length>160||shapes.length>64||notes.reduce((n,a)=>n+a.text.length,0)>32000)throw Error('Source exceeds detailed diagram limits (120 devices, 300 cables, 160 notes, 64 regions, 32,000 note characters). JSON remains available.');
    const x=model.x.slice(),y=model.y.slice();alignDiagram(x,y,links);
    const boxes=names.map((_,i)=>{const [w,h]=ART_SIZES[kinds[i]];return [x[i]-w/2,y[i]-h/2,x[i]+w/2,y[i]+h/2];});
    const lines=new Array(links.length/2);for(let i=0;i<links.length;i+=2){const a=links[i],b=links[i+1];lines[i/2]=[x[a],y[a],x[b],y[b]];}
    const extent=unionBoxes(boxes.concat(shapes.map(s=>s.box)));
    const measure=diagramMetrics(ctx),[local,instructions]=classifyNotes(notes,extent);
    const {labels,warnings}=labelPlacement(names,boxes,lines,shapes,local,x,y,measure);
    const b=unionBoxes([extent,...labels.map(l=>l.box)]),x0=b[0]-5,y0=b[1]-5,bw=b[2]-x0+5,bh=b[3]-y0+5;
    const title=wrapDiagram(model.title,800,14,measure,true),texttop=65,titleH=19*title.length;
    const limitations=model.warnings.concat(warnings);
    const ins=instructionLayout(limitations.length?[{text:'Source diagram limitations: '+limitations.join(' ')},...instructions]:instructions,measure),textend=texttop+titleH+7+ins.h;
    const top=Math.max(.32*DIAGRAM_HEIGHT,textend+30),target=Math.min(800/bw,Math.max(.82,.565*DIAGRAM_HEIGHT/bh),1.15);
    const H=Math.max(DIAGRAM_HEIGHT,Math.ceil((top+bh*target)/.90),Math.ceil(bh*target/.565)),areaHeight=H*.90-top;
    const scale=Math.min(800/bw,.565*H/bh,areaHeight/bh,1.15),ox=(DIAGRAM_WIDTH-bw*scale)/2-x0*scale,oy=top+(areaHeight-bh*scale)/2-y0*scale;
    if(!Number.isFinite(H)||H>2400||scale<=0)throw Error('Diagram page exceeds safe dimensions; JSON remains available.');
    if(scale<.5)warnings.push('Large source extent requires small diagram text.');
    return {H,scale,ox,oy,x,y,lines,labels,title,texttop,titleH,ins,warnings};
}
// Layouts are immutable and independent of theme. Bound retained entries per batch.
const layoutCache=new Map();
function getDiagramLayout(model,ctx){
    let layout=layoutCache.get(model);
    if(layout)layoutCache.delete(model);else layout=layoutDiagram(model,ctx);
    layoutCache.set(model,layout);
    if(layoutCache.size>4)layoutCache.delete(layoutCache.keys().next().value);
    return layout;
}
const artCache=[null,null];
function diagramArt(dark) {
    const index=dark?1:0;
    return artCache[index] ||= Promise.all(DIAGRAM_ART[index].map(src=>new Promise((resolve,reject)=>{const image=new Image();image.onload=()=>resolve(image);image.onerror=()=>reject(Error('Bundled device artwork failed to load.'));image.src='data:image/png;base64,'+src;}))).catch(error=>{artCache[index]=null;throw error;});
}
const DIAGRAM_THEMES=[{bg:'#ffffff',text:'#172028',heading:'#172028',cable:'#373f45',label:'#172028'}, {bg:'#10141B',text:'#C4CCD7',heading:'#70C9D0',cable:'#677C8C',label:'#B6C1CC'}];
function regionColors(rgb,dark) {
    const color=a=>`rgb(${a.map(Math.round).join(',')})`;
    if(!dark)return [color(rgb.map(c=>c*.13+255*.87)),color(rgb.map(c=>c*.45+110*.55))];
    const hi=Math.max(...rgb),lo=Math.min(...rgb),sat=hi?(hi-lo)/hi:0;
    const edge=sat>.10?rgb.map(c=>hi?(.28+.72*c/hi)*.65*255:0):[.39*255,.43*255,.48*255];
    return [color(edge.map((c,i)=>[16,20,27][i]*.87+c*.13)),color(edge)];
}
function paintDiagram(canvas,model,l,dark,art) {
    const t=DIAGRAM_THEMES[+dark],ctx=canvas.getContext('2d'),ratio=Math.min(2,Math.sqrt(DIAGRAM_LIMIT/(4*DIAGRAM_WIDTH*l.H)));
    canvas.width=Math.floor(DIAGRAM_WIDTH*ratio);canvas.height=Math.floor(l.H*ratio);
    ctx.setTransform(ratio,0,0,ratio,0,0);ctx.fillStyle=t.bg;ctx.fillRect(0,0,DIAGRAM_WIDTH,l.H);ctx.textBaseline='top';
    ctx.font=`600 14px ${FONT_FAMILY}`;ctx.fillStyle=t.heading;
    l.title.forEach((line,i)=>ctx.fillText(line,100,l.texttop+i*19));
    ctx.font=`13.3px ${FONT_FAMILY}`;
    for(let i=0;i<l.ins.cols.length;i++){let y=l.texttop+l.titleH+7,x=100+i*(l.ins.cw+40);
        for(const part of l.ins.cols[i]){for(const line of part){ctx.fillStyle=t.text;ctx.fillText(line,x,y);const n=line.match(/^\d+[.)]/);if(dark&&n){ctx.fillStyle=t.heading;ctx.fillText(n[0],x,y);}y+=18;}y+=4;}}
    ctx.save();ctx.translate(l.ox,l.oy);ctx.scale(l.scale,l.scale);ctx.lineWidth=1;
    for(const s of model.shapes){const [x,y,u,v]=s.box,[fill,stroke]=regionColors(s.color,dark);ctx.beginPath();if(s.ellipse)ctx.ellipse((x+u)/2,(y+v)/2,(u-x)/2,(v-y)/2,0,0,Math.PI*2);else ctx.rect(x,y,u-x,v-y);if(s.filled){ctx.fillStyle=fill;ctx.fill();}if(s.outlined){ctx.strokeStyle=stroke;ctx.stroke();}}
    ctx.strokeStyle=t.cable;ctx.lineWidth=1.4;ctx.beginPath();for(const [x,y,u,v] of l.lines){ctx.moveTo(x,y);ctx.lineTo(u,v);}ctx.stroke();
    ctx.imageSmoothingQuality='high';
    for(let i=0;i<model.names.length;i++){const k=model.kinds[i],[w,h]=ART_SIZES[k],x=l.x[i]-w/2,y=l.y[i]-h/2;if(k<4)ctx.drawImage(art[k],x,y,w,h);else{ctx.fillStyle=dark?'#344D5C':'#7C91A3';ctx.fillRect(x,y,w,h);ctx.strokeStyle=t.cable;ctx.strokeRect(x,y,w,h);}}
    ctx.fillStyle=t.label;let size=0;for(const label of l.labels){if(size!==label.size){size=label.size;ctx.font=`${size}px ${FONT_FAMILY}`;}label.rows.forEach((row,i)=>ctx.fillText(row,label.box[0],label.box[1]+i*(size+3)));}ctx.restore();
}
// One active preview/PNG delivery at a time. No hidden canvases or retained
// encoded images across a batch; exports are prepared only on request.
let activeDiagram=null, encodingDiagram=false, batchDiagramJob=null, retainedDiagramBytes=0;
const diagramName=output=>output.name.replace(/\.json$/i,'')+'-diagram.png';
const encodeDiagram=canvas=>new Promise((resolve,reject)=>canvas.toBlob(blob=>blob?resolve(blob):reject(Error('PNG encoding failed.')),'image/png'));
function closeDiagram() {if(activeDiagram){activeDiagram.dispose();activeDiagram=null;}}
function diagramView(output,detail,isCurrent) {
    const show=node('button','Show original diagram','small'),host=node('div',undefined,'diagram-host');
    show.onclick=async()=>{
        if(batchDiagramJob||encodingDiagram){host.replaceChildren(node('p','A package is being prepared. Try again when it is ready.','subtle'));return;}
        closeDiagram();show.disabled=true;
        const canvas=node('canvas',undefined,'preview');canvas.setAttribute('role','img');canvas.setAttribute('aria-label','Source network diagram and original assignment instructions');
        const status=node('p','Preparing diagram…','subtle');host.replaceChildren(status,canvas);
        let disposed=false,revision=0,layout;
        const valid=()=>!disposed&&isCurrent();
        const view={dispose(){disposed=true;revision++;canvas.width=canvas.height=0;host.replaceChildren();show.disabled=false;},async redraw(){if(!layout)return;const version=++revision,dark=isDark();try{const art=await diagramArt(dark);if(!valid()||version!==revision)return;paintDiagram(canvas,output.preview,layout,dark,art);status.textContent=[...output.preview.warnings,...layout.warnings].join(' ')||'Original source diagram preview';}catch(e){if(valid()&&version===revision)status.textContent=e.message;}}};
        activeDiagram=view;
        try{await yieldToBrowser();if(!valid())return;layout=getDiagramLayout(output.preview,canvas.getContext('2d'));await view.redraw();}
        catch(e){if(valid())status.textContent=e.message;}
    };
    detail.addEventListener('toggle',()=>{if(!detail.open&&show.disabled)closeDiagram();});
    return [show,host];
}

const packageBase=output=>output.name.replace(/\.json$/i,'');
const packageFolder=output=>packageBase(output).replace(/[\/:*?"<>|]+/g,'-');
const packageZipName=entries=>entries.length===1?`${packageFolder(entries[0])}.zip`:'PT2NetLab-converted.zip';
async function packageEntries(entries,isCurrent,feedback) {
    const canvas=document.createElement('canvas'),ctx=canvas.getContext('2d'),items=[],dark=isDark();
    let remaining=BATCH_OUTPUT_LIMIT-outputBytes;
    try{
        const art=await diagramArt(dark);
        for(let i=0;i<entries.length;i++){
            if(!isCurrent())return null;
            const output=entries[i],folder=packageFolder(output);
            if(feedback){feedback.hidden=false;feedback.textContent=entries.length>1?`Preparing package ${i+1} of ${entries.length}…`:'Preparing package…';}
            await yieldToBrowser();if(!isCurrent())return null;
            const layout=getDiagramLayout(output.preview,ctx);
            paintDiagram(canvas,output.preview,layout,dark,art);
            const png=await encodeDiagram(canvas);if(!isCurrent())return null;
            if(png.size>remaining)throw Error('Combined JSON and PNG output exceeds the 128 MiB retention limit.');
            remaining-=png.size;
            items.push({name:`${folder}/${output.name}`,blob:output.blob},{name:`${folder}/${diagramName(output)}`,blob:png});
        }
        return items;
    } finally { canvas.width=canvas.height=0; }
}
function packageArchive(entries,isCurrent,label,full=false,auto=false) {
    const group=node('div',undefined,'delivery'),button=node('button',label,full?'primary full':'small'),feedback=exportFeedback();
    group.append(button,feedback);
    const prepare=async()=>{
        if(batchDiagramJob||encodingDiagram){feedback.textContent='Another package is being prepared. Retry when it is ready.';feedback.hidden=false;return;}
        closeDiagram();const job={};batchDiagramJob=job;encodingDiagram=true;button.disabled=true;feedback.hidden=false;
        try{
            const items=await packageEntries(entries,isCurrent,feedback);if(!items||!isCurrent())return;
            feedback.textContent=entries.length>1?'Preparing archive…':'Preparing package ZIP…';
            const blob=await makeZip(items,isCurrent);if(!isCurrent())return;
            group.replaceChildren(fileDelivery({name:packageZipName(entries),blob},label,full));
        }catch(e){if(isCurrent()){feedback.textContent=`Package preparation failed: ${e.message}`;button.disabled=false;}}
        finally{if(batchDiagramJob===job)batchDiagramJob=null;encodingDiagram=false;}
    };
    button.onclick=prepare;
    if(auto)void prepare();
    return group;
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
function fileDelivery(entry, label, primary = false, localUrls = null) {
    const { name, blob } = entry;
    const group = node('div', undefined, 'delivery');
    const actions = node('div', undefined, primary ? '' : 'actions');
    const feedback = exportFeedback();
    const report = message => { feedback.textContent = `${name}: ${message}`; feedback.hidden = false; };
    const recovery = name.endsWith('.zip') ? 'Export individual files instead.'
        : name.endsWith('.json') ? 'Use Raw JSON / copy fallback in the file details.'
        : name.endsWith('.png') ? 'Prepare the PNG again from the original diagram.' : 'Notices remain in the file details.';
    const link = node('a', label, `action ${primary ? 'primary full' : 'small'}`);
    try {
        link.href = URL.createObjectURL(blob);
        urls.add(link.href);
        if(localUrls) localUrls.add(link.href);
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
// Raw JSON is a potentially large UTF-16 copy. Retain only the currently open view.
let activeRaw=null;
function closeRaw(){if(activeRaw){const view=activeRaw;activeRaw=null;view.dispose();}}
function rawJSONView(output,detail,isCurrent){
    const raw=node('details'),summary=node('summary','Raw JSON / copy fallback');raw.append(summary);
    let revision=0;
    const view={dispose(){revision++;raw.open=false;raw.replaceChildren(summary);}};
    raw.addEventListener('toggle',async()=>{
        if(!raw.open){if(activeRaw===view)closeRaw();return;}
        if(activeRaw===view)return;
        closeRaw();activeRaw=view;const version=++revision;
        const valid=()=>activeRaw===view&&version===revision&&raw.open&&detail.open&&isCurrent();
        try{
            const text=await output.blob.text();if(!valid())return;
            const area=node('textarea');area.readOnly=true;area.value=text;
            const copy=node('button','Copy JSON','small');
            copy.onclick=async()=>{try{await navigator.clipboard.writeText(area.value);copy.textContent='Copied';}catch{area.focus();area.select();copy.textContent='Select and copy manually';}};
            raw.append(area,copy);
        }catch{if(valid())raw.append(node('p','JSON preview unavailable.'));}
    });
    detail.addEventListener('toggle',()=>{if(!detail.open&&activeRaw===view)closeRaw();});
    return raw;
}
function createResultRow(output, individual, generationIsCurrent) {
    const li = node('li', undefined, 'fileitem');
    li.append(node('div', output.name, 'filename'), node('div', `${output.stats.devices} devices · ${output.stats.links} links · ${output.warnings.length} notices`, 'filestate ' + (output.warnings.length ? 'warn' : 'ok')));
    if (individual) li.append(packageArchive([output], generationIsCurrent, 'Download package'));
    const detail = node('details', undefined, 'filedetail');
    detail.append(node('summary', 'Notices & preview'));
    onFirstOpen(detail, () => {
        if (!generationIsCurrent()) return;
        const notices = output.warnings.join('\n');
        detail.append(node('strong', 'Conversion notices'), node('pre', notices || 'No conversion notices.'));
        const text = `Conversion report\n${JSON.stringify(output.stats, null, 2)}\n\nNotices\n${notices}`;
        const diagram = diagramView(output,detail,generationIsCurrent);
        const raw = rawJSONView(output,detail,generationIsCurrent);
        detail.append(...diagram, raw);
    });
    li.append(detail);
    return li;
}

// One application state; only user actions and conversion completion update the view.
let queue = [], outputs = [], outputBytes = 0, running = false, nextId = 0, generation = 0;
const urls = new Set();
function notice(message = '') {
    $('notice').textContent = message;
    $('notice').hidden = !message;
}
function status(message) { $('status').textContent = message; }
function clearOutputs() {
    generation++;
    closeDiagram();closeRaw();
    retainedDiagramBytes=0;
    for (const url of urls) URL.revokeObjectURL(url);
    urls.clear();
    outputs = [];outputBytes=0;layoutCache.clear();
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
    const exportActions=$('exportActions'),primary=node('div'),help=$('downloadHelp');
    exportActions.replaceChildren(primary);
    help.hidden = !count;
    if (count) help.textContent = 'Each download package contains the NetLab JSON translation and the original-source diagram PNG for every successful file. Your device controls download locations. If saving is blocked' +
        (embedded ? ' in this embedded view' : ' here') + ', try another available export option or open the hosted page in a full browser. Raw JSON remains available under each file’s details.';
    const batch = queue.length > 1;
    if (!batch && count) primary.append(packageArchive([outputs[0]], isCurrent, 'Download package', true, true));
    if (batch && count) primary.append(packageArchive(outputs, isCurrent, 'Download All', true, true));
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
                outputs.push(output);outputBytes+=output.blob.size;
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
$('resultDetails').addEventListener('toggle',()=>{if(!$('resultDetails').open){closeDiagram();closeRaw();}});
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
preference.addEventListener('change', () => {syncThemeButton(); if(activeDiagram&&!theme.theme)void activeDiagram.redraw();});
themeButton.onclick = () => {
    theme.theme = isDark() ? 'light' : 'dark';
    syncThemeButton();
    if(activeDiagram)void activeDiagram.redraw();
};
syncControls();

})();
