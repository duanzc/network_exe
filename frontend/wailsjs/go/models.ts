export namespace checkup {
	
	export class SysBrief {
	    hostname: string;
	    iface: string;
	    ip: string;
	    gateway: string;
	    dns: string[];
	
	    static createFrom(source: any = {}) {
	        return new SysBrief(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.hostname = source["hostname"];
	        this.iface = source["iface"];
	        this.ip = source["ip"];
	        this.gateway = source["gateway"];
	        this.dns = source["dns"];
	    }
	}
	export class CheckupStep {
	    id: string;
	    name: string;
	    level: string;
	    title: string;
	    detail: string;
	    elapsedMs: number;
	
	    static createFrom(source: any = {}) {
	        return new CheckupStep(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.level = source["level"];
	        this.title = source["title"];
	        this.detail = source["detail"];
	        this.elapsedMs = source["elapsedMs"];
	    }
	}
	export class CheckupResult {
	    target: string;
	    startedAt: string;
	    durationMs: number;
	    overall: string;
	    conclusion: string;
	    suggestions: string[];
	    steps: CheckupStep[];
	    sys: SysBrief;
	
	    static createFrom(source: any = {}) {
	        return new CheckupResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target = source["target"];
	        this.startedAt = source["startedAt"];
	        this.durationMs = source["durationMs"];
	        this.overall = source["overall"];
	        this.conclusion = source["conclusion"];
	        this.suggestions = source["suggestions"];
	        this.steps = this.convertValues(source["steps"], CheckupStep);
	        this.sys = this.convertValues(source["sys"], SysBrief);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	

}

export namespace discover {
	
	export class Request {
	    taskId: string;
	    durationSec: number;
	    adapters?: string[];
	    active: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.durationSec = source["durationSec"];
	        this.adapters = source["adapters"];
	        this.active = source["active"];
	    }
	}

}

export namespace dnsx {
	
	export class DNSRecord {
	    name: string;
	    ttl: number;
	    type: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new DNSRecord(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.ttl = source["ttl"];
	        this.type = source["type"];
	        this.value = source["value"];
	    }
	}
	export class DNSRequest {
	    name: string;
	    type: string;
	    servers: string[];
	
	    static createFrom(source: any = {}) {
	        return new DNSRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.servers = source["servers"];
	    }
	}
	export class DNSResult {
	    server: string;
	    isSystem: boolean;
	    ok: boolean;
	    elapsedMs: number;
	    rcode: string;
	    records: DNSRecord[];
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new DNSResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.server = source["server"];
	        this.isSystem = source["isSystem"];
	        this.ok = source["ok"];
	        this.elapsedMs = source["elapsedMs"];
	        this.rcode = source["rcode"];
	        this.records = this.convertValues(source["records"], DNSRecord);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DNSResponse {
	    name: string;
	    type: string;
	    results: DNSResult[];
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new DNSResponse(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.results = this.convertValues(source["results"], DNSResult);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace fingerprint {
	
	export class Request {
	    taskId: string;
	    hosts: string[];
	    ports: number[];
	    timeoutMs: number;
	    concurrency: number;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.hosts = source["hosts"];
	        this.ports = source["ports"];
	        this.timeoutMs = source["timeoutMs"];
	        this.concurrency = source["concurrency"];
	    }
	}

}

export namespace httpcheck {
	
	export class HTTPRequest {
	    url: string;
	    method: string;
	    headers: Record<string, string>;
	    timeoutMs: number;
	    followRedirect: boolean;
	
	    static createFrom(source: any = {}) {
	        return new HTTPRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.url = source["url"];
	        this.method = source["method"];
	        this.headers = source["headers"];
	        this.timeoutMs = source["timeoutMs"];
	        this.followRedirect = source["followRedirect"];
	    }
	}
	export class HeaderKV {
	    key: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new HeaderKV(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.value = source["value"];
	    }
	}
	export class TLSInfo {
	    enabled: boolean;
	    version: string;
	    cipher: string;
	    alpn: string;
	    subject: string;
	    issuer: string;
	    notBefore: string;
	    notAfter: string;
	    daysLeft: number;
	    expired: boolean;
	    selfSigned: boolean;
	    hostnameMatch: boolean;
	    hostnameErr?: string;
	    trusted: boolean;
	    trustErr?: string;
	    sans: string[];
	    serial: string;
	    chainLen: number;
	
	    static createFrom(source: any = {}) {
	        return new TLSInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.version = source["version"];
	        this.cipher = source["cipher"];
	        this.alpn = source["alpn"];
	        this.subject = source["subject"];
	        this.issuer = source["issuer"];
	        this.notBefore = source["notBefore"];
	        this.notAfter = source["notAfter"];
	        this.daysLeft = source["daysLeft"];
	        this.expired = source["expired"];
	        this.selfSigned = source["selfSigned"];
	        this.hostnameMatch = source["hostnameMatch"];
	        this.hostnameErr = source["hostnameErr"];
	        this.trusted = source["trusted"];
	        this.trustErr = source["trustErr"];
	        this.sans = source["sans"];
	        this.serial = source["serial"];
	        this.chainLen = source["chainLen"];
	    }
	}
	export class Timings {
	    dnsMs: number;
	    connectMs: number;
	    tlsMs: number;
	    ttfbMs: number;
	    totalMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Timings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.dnsMs = source["dnsMs"];
	        this.connectMs = source["connectMs"];
	        this.tlsMs = source["tlsMs"];
	        this.ttfbMs = source["ttfbMs"];
	        this.totalMs = source["totalMs"];
	    }
	}
	export class HTTPResult {
	    ok: boolean;
	    url: string;
	    finalUrl: string;
	    method: string;
	    statusCode: number;
	    status: string;
	    proto: string;
	    timings: Timings;
	    tls: TLSInfo;
	    headers: HeaderKV[];
	    bodyBytes: number;
	    redirects: number;
	    error?: string;
	    time: string;
	
	    static createFrom(source: any = {}) {
	        return new HTTPResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ok = source["ok"];
	        this.url = source["url"];
	        this.finalUrl = source["finalUrl"];
	        this.method = source["method"];
	        this.statusCode = source["statusCode"];
	        this.status = source["status"];
	        this.proto = source["proto"];
	        this.timings = this.convertValues(source["timings"], Timings);
	        this.tls = this.convertValues(source["tls"], TLSInfo);
	        this.headers = this.convertValues(source["headers"], HeaderKV);
	        this.bodyBytes = source["bodyBytes"];
	        this.redirects = source["redirects"];
	        this.error = source["error"];
	        this.time = source["time"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	

}

export namespace iperf {
	
	export class ClientRequest {
	    taskId: string;
	    host: string;
	    port: number;
	    dir: string;
	    streams: number;
	    durationSec: number;
	    timeoutMs: number;
	
	    static createFrom(source: any = {}) {
	        return new ClientRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.dir = source["dir"];
	        this.streams = source["streams"];
	        this.durationSec = source["durationSec"];
	        this.timeoutMs = source["timeoutMs"];
	    }
	}
	export class ServerSnapshot {
	    running: boolean;
	    port: number;
	    activeConns: number;
	    activeDir: string;
	    activeClient: string;
	    upMbps: number;
	    downMbps: number;
	    totalRx: number;
	    totalTx: number;
	    lastSession: string;
	    since: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new ServerSnapshot(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.port = source["port"];
	        this.activeConns = source["activeConns"];
	        this.activeDir = source["activeDir"];
	        this.activeClient = source["activeClient"];
	        this.upMbps = source["upMbps"];
	        this.downMbps = source["downMbps"];
	        this.totalRx = source["totalRx"];
	        this.totalTx = source["totalTx"];
	        this.lastSession = source["lastSession"];
	        this.since = source["since"];
	        this.error = source["error"];
	    }
	}

}

export namespace main {
	
	export class VersionInfo {
	    version: string;
	    dataDir: string;
	    isAdmin: boolean;
	    os: string;
	
	    static createFrom(source: any = {}) {
	        return new VersionInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.dataDir = source["dataDir"];
	        this.isAdmin = source["isAdmin"];
	        this.os = source["os"];
	    }
	}

}

export namespace patrol {
	
	export class Item {
	    id: string;
	    name: string;
	    host: string;
	    ports: number[];
	    intervalMin: number;
	    enabled: boolean;
	    createdAt: string;
	    lastRun?: string;
	    lastOk?: boolean;
	    lastRttMs?: number;
	    lastError?: string;
	    nextDue?: string;
	
	    static createFrom(source: any = {}) {
	        return new Item(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.host = source["host"];
	        this.ports = source["ports"];
	        this.intervalMin = source["intervalMin"];
	        this.enabled = source["enabled"];
	        this.createdAt = source["createdAt"];
	        this.lastRun = source["lastRun"];
	        this.lastOk = source["lastOk"];
	        this.lastRttMs = source["lastRttMs"];
	        this.lastError = source["lastError"];
	        this.nextDue = source["nextDue"];
	    }
	}
	export class PortResult {
	    port: number;
	    open: boolean;
	
	    static createFrom(source: any = {}) {
	        return new PortResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.port = source["port"];
	        this.open = source["open"];
	    }
	}
	export class Record {
	    time: string;
	    itemId: string;
	    name: string;
	    host: string;
	    ok: boolean;
	    pingOk: boolean;
	    rttMs: number;
	    ports: PortResult[];
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Record(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.time = source["time"];
	        this.itemId = source["itemId"];
	        this.name = source["name"];
	        this.host = source["host"];
	        this.ok = source["ok"];
	        this.pingOk = source["pingOk"];
	        this.rttMs = source["rttMs"];
	        this.ports = this.convertValues(source["ports"], PortResult);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class State {
	    items: Item[];
	    records: Record[];
	    running: boolean;
	    dataFile: string;
	    maxRecords: number;
	
	    static createFrom(source: any = {}) {
	        return new State(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.items = this.convertValues(source["items"], Item);
	        this.records = this.convertValues(source["records"], Record);
	        this.running = source["running"];
	        this.dataFile = source["dataFile"];
	        this.maxRecords = source["maxRecords"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace probe {
	
	export class MtuRequest {
	    taskId: string;
	    target: string;
	    maxMtu: number;
	    timeoutMs: number;
	    probeGateway: boolean;
	
	    static createFrom(source: any = {}) {
	        return new MtuRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.target = source["target"];
	        this.maxMtu = source["maxMtu"];
	        this.timeoutMs = source["timeoutMs"];
	        this.probeGateway = source["probeGateway"];
	    }
	}
	export class PingRequest {
	    taskId: string;
	    target: string;
	    mode: string;
	    port: number;
	    count: number;
	    intervalMs: number;
	    timeoutMs: number;
	    size: number;
	    ttl: number;
	
	    static createFrom(source: any = {}) {
	        return new PingRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.target = source["target"];
	        this.mode = source["mode"];
	        this.port = source["port"];
	        this.count = source["count"];
	        this.intervalMs = source["intervalMs"];
	        this.timeoutMs = source["timeoutMs"];
	        this.size = source["size"];
	        this.ttl = source["ttl"];
	    }
	}
	export class PortScanRequest {
	    taskId: string;
	    hosts: string[];
	    ports: number[];
	    concurrency: number;
	    timeoutMs: number;
	
	    static createFrom(source: any = {}) {
	        return new PortScanRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.hosts = source["hosts"];
	        this.ports = source["ports"];
	        this.concurrency = source["concurrency"];
	        this.timeoutMs = source["timeoutMs"];
	    }
	}
	export class TraceRequest {
	    taskId: string;
	    target: string;
	    maxHops: number;
	    timeoutMs: number;
	    probes: number;
	
	    static createFrom(source: any = {}) {
	        return new TraceRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.target = source["target"];
	        this.maxHops = source["maxHops"];
	        this.timeoutMs = source["timeoutMs"];
	        this.probes = source["probes"];
	    }
	}

}

export namespace report {
	
	export class EnvInfo {
	    hostname: string;
	    ip: string;
	    gateway: string;
	    dns: string;
	    os: string;
	    tool: string;
	
	    static createFrom(source: any = {}) {
	        return new EnvInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.hostname = source["hostname"];
	        this.ip = source["ip"];
	        this.gateway = source["gateway"];
	        this.dns = source["dns"];
	        this.os = source["os"];
	        this.tool = source["tool"];
	    }
	}
	export class KV {
	    key: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new KV(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.value = source["value"];
	    }
	}
	export class Section {
	    title: string;
	    columns: string[];
	    rows: string[][];
	    note: string;
	
	    static createFrom(source: any = {}) {
	        return new Section(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.title = source["title"];
	        this.columns = source["columns"];
	        this.rows = source["rows"];
	        this.note = source["note"];
	    }
	}
	export class Payload {
	    title: string;
	    kind: string;
	    target: string;
	    startedAt: string;
	    durationMs: number;
	    conclusion: string;
	    overall: string;
	    summary: KV[];
	    suggestions: string[];
	    sections: Section[];
	    env: EnvInfo;
	    generatedAt: string;
	
	    static createFrom(source: any = {}) {
	        return new Payload(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.title = source["title"];
	        this.kind = source["kind"];
	        this.target = source["target"];
	        this.startedAt = source["startedAt"];
	        this.durationMs = source["durationMs"];
	        this.conclusion = source["conclusion"];
	        this.overall = source["overall"];
	        this.summary = this.convertValues(source["summary"], KV);
	        this.suggestions = source["suggestions"];
	        this.sections = this.convertValues(source["sections"], Section);
	        this.env = this.convertValues(source["env"], EnvInfo);
	        this.generatedAt = source["generatedAt"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace scan {
	
	export class SweepRequest {
	    taskId: string;
	    subnet: string;
	    subnets?: string[];
	    concurrency: number;
	    timeoutMs: number;
	    useArp: boolean;
	    resolveHostname: boolean;
	    localSubnets: string[];
	
	    static createFrom(source: any = {}) {
	        return new SweepRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.subnet = source["subnet"];
	        this.subnets = source["subnets"];
	        this.concurrency = source["concurrency"];
	        this.timeoutMs = source["timeoutMs"];
	        this.useArp = source["useArp"];
	        this.resolveHostname = source["resolveHostname"];
	        this.localSubnets = source["localSubnets"];
	    }
	}

}

export namespace speed {
	
	export class Request {
	    taskId: string;
	    url: string;
	    direction: string;
	    streams: number;
	    durationSec: number;
	    pingTarget: string;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.url = source["url"];
	        this.direction = source["direction"];
	        this.streams = source["streams"];
	        this.durationSec = source["durationSec"];
	        this.pingTarget = source["pingTarget"];
	    }
	}

}

export namespace store {
	
	export class HistoryEntry {
	    id: string;
	    kind: string;
	    title: string;
	    target: string;
	    time: string;
	    summary: string;
	    level: string;
	    report?: report.Payload;
	
	    static createFrom(source: any = {}) {
	        return new HistoryEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.kind = source["kind"];
	        this.title = source["title"];
	        this.target = source["target"];
	        this.time = source["time"];
	        this.summary = source["summary"];
	        this.level = source["level"];
	        this.report = this.convertValues(source["report"], report.Payload);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace storm {
	
	export class LoopRequest {
	    taskId: string;
	    adapters?: string[];
	    durationSec?: number;
	    intervalMs?: number;
	    warnPps?: number;
	    badPps?: number;
	    pctWarn?: number;
	
	    static createFrom(source: any = {}) {
	        return new LoopRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.adapters = source["adapters"];
	        this.durationSec = source["durationSec"];
	        this.intervalMs = source["intervalMs"];
	        this.warnPps = source["warnPps"];
	        this.badPps = source["badPps"];
	        this.pctWarn = source["pctWarn"];
	    }
	}

}

export namespace sysinfo {
	
	export class IPInfo {
	    ip: string;
	    mask: string;
	    prefix: number;
	    cidr: string;
	
	    static createFrom(source: any = {}) {
	        return new IPInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ip = source["ip"];
	        this.mask = source["mask"];
	        this.prefix = source["prefix"];
	        this.cidr = source["cidr"];
	    }
	}
	export class AdapterInfo {
	    index: number;
	    name: string;
	    desc: string;
	    type: string;
	    linkMbps: number;
	    mac: string;
	    mtu: number;
	    up: boolean;
	    loopback: boolean;
	    ipv4: IPInfo[];
	    ipv6: string[];
	    gateways: string[];
	    dns: string[];
	    isDefault: boolean;
	
	    static createFrom(source: any = {}) {
	        return new AdapterInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.name = source["name"];
	        this.desc = source["desc"];
	        this.type = source["type"];
	        this.linkMbps = source["linkMbps"];
	        this.mac = source["mac"];
	        this.mtu = source["mtu"];
	        this.up = source["up"];
	        this.loopback = source["loopback"];
	        this.ipv4 = this.convertValues(source["ipv4"], IPInfo);
	        this.ipv6 = source["ipv6"];
	        this.gateways = source["gateways"];
	        this.dns = source["dns"];
	        this.isDefault = source["isDefault"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class GatewayProbe {
	    ifIndex: number;
	    name: string;
	    subnet: string;
	    gateway: string;
	    ok: boolean;
	    rttMs: number;
	    sent: number;
	    recv: number;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new GatewayProbe(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ifIndex = source["ifIndex"];
	        this.name = source["name"];
	        this.subnet = source["subnet"];
	        this.gateway = source["gateway"];
	        this.ok = source["ok"];
	        this.rttMs = source["rttMs"];
	        this.sent = source["sent"];
	        this.recv = source["recv"];
	        this.error = source["error"];
	    }
	}
	
	export class LocalPort {
	    proto: string;
	    localIp: string;
	    localPort: number;
	    remoteIp?: string;
	    remotePort?: number;
	    state: string;
	    pid: number;
	    process: string;
	
	    static createFrom(source: any = {}) {
	        return new LocalPort(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proto = source["proto"];
	        this.localIp = source["localIp"];
	        this.localPort = source["localPort"];
	        this.remoteIp = source["remoteIp"];
	        this.remotePort = source["remotePort"];
	        this.state = source["state"];
	        this.pid = source["pid"];
	        this.process = source["process"];
	    }
	}
	export class SysInfo {
	    hostname: string;
	    domain: string;
	    isAdmin: boolean;
	    adapters: AdapterInfo[];
	    gateway: string;
	    gateways: string[];
	    dns: string[];
	    primaryIp: string;
	    primaryIface: string;
	    primaryCidr: string;
	    primaryAddr: string;
	    primaryMac: string;
	    localSubnets: string[];
	
	    static createFrom(source: any = {}) {
	        return new SysInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.hostname = source["hostname"];
	        this.domain = source["domain"];
	        this.isAdmin = source["isAdmin"];
	        this.adapters = this.convertValues(source["adapters"], AdapterInfo);
	        this.gateway = source["gateway"];
	        this.gateways = source["gateways"];
	        this.dns = source["dns"];
	        this.primaryIp = source["primaryIp"];
	        this.primaryIface = source["primaryIface"];
	        this.primaryCidr = source["primaryCidr"];
	        this.primaryAddr = source["primaryAddr"];
	        this.primaryMac = source["primaryMac"];
	        this.localSubnets = source["localSubnets"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

