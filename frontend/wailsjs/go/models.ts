export namespace main {
	
	export class Activity {
	    time: string;
	    source: string;
	    tool: string;
	    detail: string;
	    ok: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Activity(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.time = source["time"];
	        this.source = source["source"];
	        this.tool = source["tool"];
	        this.detail = source["detail"];
	        this.ok = source["ok"];
	    }
	}
	export class AdvancedFinding {
	    category: string;
	    evidence: string;
	    offset: number;
	    file_offset: string;
	    rva: string;
	    kind: string;
	    patch: string;
	    length: number;
	
	    static createFrom(source: any = {}) {
	        return new AdvancedFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.category = source["category"];
	        this.evidence = source["evidence"];
	        this.offset = source["offset"];
	        this.file_offset = source["file_offset"];
	        this.rva = source["rva"];
	        this.kind = source["kind"];
	        this.patch = source["patch"];
	        this.length = source["length"];
	    }
	}
	export class PatchOp {
	    offset: string;
	    bytes: string;
	    expect: string;
	
	    static createFrom(source: any = {}) {
	        return new PatchOp(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.bytes = source["bytes"];
	        this.expect = source["expect"];
	    }
	}
	export class AdvancedPatchPlan {
	    success: boolean;
	    mode: string;
	    findings: AdvancedFinding[];
	    ops: PatchOp[];
	    applied: boolean;
	    patched_bytes: number;
	    new_hash: string;
	    fingerprint: string;
	    rollback_available: boolean;
	    note: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new AdvancedPatchPlan(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.mode = source["mode"];
	        this.findings = this.convertValues(source["findings"], AdvancedFinding);
	        this.ops = this.convertValues(source["ops"], PatchOp);
	        this.applied = source["applied"];
	        this.patched_bytes = source["patched_bytes"];
	        this.new_hash = source["new_hash"];
	        this.fingerprint = source["fingerprint"];
	        this.rollback_available = source["rollback_available"];
	        this.note = source["note"];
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
	export class AssembleResult {
	    success: boolean;
	    bytes: string;
	    length: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new AssembleResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.bytes = source["bytes"];
	        this.length = source["length"];
	        this.error = source["error"];
	    }
	}
	export class ExportInfo {
	    name: string;
	    ordinal: number;
	    function_rva: string;
	
	    static createFrom(source: any = {}) {
	        return new ExportInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.ordinal = source["ordinal"];
	        this.function_rva = source["function_rva"];
	    }
	}
	export class ImportInfo {
	    dll: string;
	    functions: string[];
	
	    static createFrom(source: any = {}) {
	        return new ImportInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.dll = source["dll"];
	        this.functions = source["functions"];
	    }
	}
	export class BinaryInfo {
	    success: boolean;
	    imports: ImportInfo[];
	    exports: ExportInfo[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new BinaryInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.imports = this.convertValues(source["imports"], ImportInfo);
	        this.exports = this.convertValues(source["exports"], ExportInfo);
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
	export class CLRHeaderInfo {
	    success: boolean;
	    managed: boolean;
	    cb: number;
	    runtime_major: number;
	    runtime_minor: number;
	    metadata_rva: number;
	    metadata_size: number;
	    flags: number;
	    entry_point_token: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new CLRHeaderInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.managed = source["managed"];
	        this.cb = source["cb"];
	        this.runtime_major = source["runtime_major"];
	        this.runtime_minor = source["runtime_minor"];
	        this.metadata_rva = source["metadata_rva"];
	        this.metadata_size = source["metadata_size"];
	        this.flags = source["flags"];
	        this.entry_point_token = source["entry_point_token"];
	        this.error = source["error"];
	    }
	}
	export class CallSite {
	    offset: string;
	    rva: string;
	    kind: string;
	    length: number;
	
	    static createFrom(source: any = {}) {
	        return new CallSite(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.rva = source["rva"];
	        this.kind = source["kind"];
	        this.length = source["length"];
	    }
	}
	export class CallSiteResult {
	    success: boolean;
	    api: string;
	    sites: CallSite[];
	    count: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new CallSiteResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.api = source["api"];
	        this.sites = this.convertValues(source["sites"], CallSite);
	        this.count = source["count"];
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
	export class CodeCave {
	    file_offset: string;
	    rva: string;
	    size: number;
	    section: string;
	    fill: string;
	
	    static createFrom(source: any = {}) {
	        return new CodeCave(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.file_offset = source["file_offset"];
	        this.rva = source["rva"];
	        this.size = source["size"];
	        this.section = source["section"];
	        this.fill = source["fill"];
	    }
	}
	export class CodeCaveResult {
	    success: boolean;
	    caves: CodeCave[];
	    count: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new CodeCaveResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.caves = this.convertValues(source["caves"], CodeCave);
	        this.count = source["count"];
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
	export class DataDirectory {
	    name: string;
	    rva: number;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new DataDirectory(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.rva = source["rva"];
	        this.size = source["size"];
	    }
	}
	export class DirectoryResult {
	    success: boolean;
	    directories: DataDirectory[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new DirectoryResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.directories = this.convertValues(source["directories"], DataDirectory);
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
	export class Instruction {
	    offset: number;
	    bytes: string;
	    mnemonic: string;
	    length: number;
	
	    static createFrom(source: any = {}) {
	        return new Instruction(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.bytes = source["bytes"];
	        this.mnemonic = source["mnemonic"];
	        this.length = source["length"];
	    }
	}
	export class DisassemblyResult {
	    success: boolean;
	    instructions: Instruction[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new DisassemblyResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.instructions = this.convertValues(source["instructions"], Instruction);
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
	
	export class GateFinding {
	    category: string;
	    evidence: string;
	    offset: number;
	    file_offset: string;
	    rva: string;
	    section: string;
	    suggestion: string;
	
	    static createFrom(source: any = {}) {
	        return new GateFinding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.category = source["category"];
	        this.evidence = source["evidence"];
	        this.offset = source["offset"];
	        this.file_offset = source["file_offset"];
	        this.rva = source["rva"];
	        this.section = source["section"];
	        this.suggestion = source["suggestion"];
	    }
	}
	export class HarnessConfig {
	    harness: string;
	    endpoint: string;
	    config: Record<string, any>;
	
	    static createFrom(source: any = {}) {
	        return new HarnessConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.harness = source["harness"];
	        this.endpoint = source["endpoint"];
	        this.config = source["config"];
	    }
	}
	export class HistoryEntry {
	    sequence: number;
	    hash: string;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new HistoryEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sequence = source["sequence"];
	        this.hash = source["hash"];
	        this.size = source["size"];
	    }
	}
	export class HistoryResult {
	    success: boolean;
	    entries: HistoryEntry[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new HistoryResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.entries = this.convertValues(source["entries"], HistoryEntry);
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
	
	export class InjectionResult {
	    success: boolean;
	    alloc_address: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new InjectionResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.alloc_address = source["alloc_address"];
	        this.error = source["error"];
	    }
	}
	
	export class MCPStatusInfo {
	    running: boolean;
	    port: number;
	    endpoint: string;
	    version: string;
	    calls: number;
	
	    static createFrom(source: any = {}) {
	        return new MCPStatusInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.port = source["port"];
	        this.endpoint = source["endpoint"];
	        this.version = source["version"];
	        this.calls = source["calls"];
	    }
	}
	export class MCPTool {
	    name: string;
	    description: string;
	    inputSchema: Record<string, any>;
	
	    static createFrom(source: any = {}) {
	        return new MCPTool(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.description = source["description"];
	        this.inputSchema = source["inputSchema"];
	    }
	}
	export class MemoryData {
	    success: boolean;
	    pid: number;
	    address: string;
	    size: number;
	    data_hex: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new MemoryData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.pid = source["pid"];
	        this.address = source["address"];
	        this.size = source["size"];
	        this.data_hex = source["data_hex"];
	        this.error = source["error"];
	    }
	}
	export class MemoryDifference {
	    offset: number;
	    before: number;
	    after: number;
	
	    static createFrom(source: any = {}) {
	        return new MemoryDifference(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.before = source["before"];
	        this.after = source["after"];
	    }
	}
	export class MemoryDiffResult {
	    success: boolean;
	    differences: MemoryDifference[];
	    count: number;
	
	    static createFrom(source: any = {}) {
	        return new MemoryDiffResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.differences = this.convertValues(source["differences"], MemoryDifference);
	        this.count = source["count"];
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
	
	export class MemoryRegion {
	    base_address: string;
	    allocation_base: string;
	    size: number;
	    state: number;
	    protect: number;
	    type: number;
	
	    static createFrom(source: any = {}) {
	        return new MemoryRegion(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_address = source["base_address"];
	        this.allocation_base = source["allocation_base"];
	        this.size = source["size"];
	        this.state = source["state"];
	        this.protect = source["protect"];
	        this.type = source["type"];
	    }
	}
	export class MemoryScanMatch {
	    address: string;
	    bytes: string;
	
	    static createFrom(source: any = {}) {
	        return new MemoryScanMatch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.address = source["address"];
	        this.bytes = source["bytes"];
	    }
	}
	export class MemoryScanResult {
	    success: boolean;
	    matches: MemoryScanMatch[];
	    count: number;
	    scanned: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new MemoryScanResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.matches = this.convertValues(source["matches"], MemoryScanMatch);
	        this.count = source["count"];
	        this.scanned = source["scanned"];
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
	export class MemoryWriteResult {
	    success: boolean;
	    address: string;
	    written: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new MemoryWriteResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.address = source["address"];
	        this.written = source["written"];
	        this.error = source["error"];
	    }
	}
	export class MetadataStream {
	    name: string;
	    offset: number;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new MetadataStream(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.offset = source["offset"];
	        this.size = source["size"];
	    }
	}
	export class MetadataInfo {
	    success: boolean;
	    signature: string;
	    version: string;
	    version_string: string;
	    streams: MetadataStream[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new MetadataInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.signature = source["signature"];
	        this.version = source["version"];
	        this.version_string = source["version_string"];
	        this.streams = this.convertValues(source["streams"], MetadataStream);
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
	
	export class ModProject {
	    format: string;
	    name: string;
	    version: string;
	    author: string;
	    notes: string;
	    target_path: string;
	    target_sha256: string;
	    created: string;
	    ops: PatchOp[];
	    fingerprint: string;
	    tools_required: string[];
	
	    static createFrom(source: any = {}) {
	        return new ModProject(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.format = source["format"];
	        this.name = source["name"];
	        this.version = source["version"];
	        this.author = source["author"];
	        this.notes = source["notes"];
	        this.target_path = source["target_path"];
	        this.target_sha256 = source["target_sha256"];
	        this.created = source["created"];
	        this.ops = this.convertValues(source["ops"], PatchOp);
	        this.fingerprint = source["fingerprint"];
	        this.tools_required = source["tools_required"];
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
	export class ModProjectResult {
	    success: boolean;
	    path: string;
	    message: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ModProjectResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.path = source["path"];
	        this.message = source["message"];
	        this.error = source["error"];
	    }
	}
	export class ModuleInfo {
	    name: string;
	    path: string;
	    base_address: string;
	    base_size: number;
	
	    static createFrom(source: any = {}) {
	        return new ModuleInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.base_address = source["base_address"];
	        this.base_size = source["base_size"];
	    }
	}
	export class ModuleList {
	    success: boolean;
	    modules: ModuleInfo[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ModuleList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.modules = this.convertValues(source["modules"], ModuleInfo);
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
	export class RecentTarget {
	    path: string;
	    name: string;
	    size: number;
	    sha256: string;
	    last_seen: string;
	    exists: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RecentTarget(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.size = source["size"];
	        this.sha256 = source["sha256"];
	        this.last_seen = source["last_seen"];
	        this.exists = source["exists"];
	    }
	}
	export class OverviewInfo {
	    version: string;
	    tool_count: number;
	    preset_count: number;
	    backup_dir: string;
	    audit_log: string;
	    recent: RecentTarget[];
	    mcp?: MCPStatusInfo;
	
	    static createFrom(source: any = {}) {
	        return new OverviewInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.tool_count = source["tool_count"];
	        this.preset_count = source["preset_count"];
	        this.backup_dir = source["backup_dir"];
	        this.audit_log = source["audit_log"];
	        this.recent = this.convertValues(source["recent"], RecentTarget);
	        this.mcp = this.convertValues(source["mcp"], MCPStatusInfo);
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
	
	export class PatchResult {
	    success: boolean;
	    new_hash: string;
	    message: string;
	    patched_offset: number;
	    patched_bytes: number;
	
	    static createFrom(source: any = {}) {
	        return new PatchResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.new_hash = source["new_hash"];
	        this.message = source["message"];
	        this.patched_offset = source["patched_offset"];
	        this.patched_bytes = source["patched_bytes"];
	    }
	}
	export class PatternMatch {
	    offset: number;
	    file_offset: string;
	    bytes: string;
	
	    static createFrom(source: any = {}) {
	        return new PatternMatch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.file_offset = source["file_offset"];
	        this.bytes = source["bytes"];
	    }
	}
	export class PatternResult {
	    success: boolean;
	    pattern: string;
	    matches: PatternMatch[];
	    count: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new PatternResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.pattern = source["pattern"];
	        this.matches = this.convertValues(source["matches"], PatternMatch);
	        this.count = source["count"];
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
	export class PointerChainResult {
	    success: boolean;
	    addresses: string[];
	    final_address: string;
	    value_hex: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new PointerChainResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.addresses = source["addresses"];
	        this.final_address = source["final_address"];
	        this.value_hex = source["value_hex"];
	        this.error = source["error"];
	    }
	}
	export class PresetInfo {
	    name: string;
	    description: string;
	    outcome: string;
	
	    static createFrom(source: any = {}) {
	        return new PresetInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.description = source["description"];
	        this.outcome = source["outcome"];
	    }
	}
	export class PresetResult {
	    success: boolean;
	    preset: string;
	    findings: GateFinding[];
	    patch_plan: PatchOp[];
	    applied: boolean;
	    patched_bytes: number;
	    new_hash: string;
	    fingerprint: string;
	    rollback_available: boolean;
	    note: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new PresetResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.preset = source["preset"];
	        this.findings = this.convertValues(source["findings"], GateFinding);
	        this.patch_plan = this.convertValues(source["patch_plan"], PatchOp);
	        this.applied = source["applied"];
	        this.patched_bytes = source["patched_bytes"];
	        this.new_hash = source["new_hash"];
	        this.fingerprint = source["fingerprint"];
	        this.rollback_available = source["rollback_available"];
	        this.note = source["note"];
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
	export class PreviewResult {
	    success: boolean;
	    offset: number;
	    original: string;
	    new: string;
	    length: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new PreviewResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.offset = source["offset"];
	        this.original = source["original"];
	        this.new = source["new"];
	        this.length = source["length"];
	        this.error = source["error"];
	    }
	}
	export class ProcessInfo {
	    pid: number;
	    parent_pid: number;
	    name: string;
	    threads: number;
	
	    static createFrom(source: any = {}) {
	        return new ProcessInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pid = source["pid"];
	        this.parent_pid = source["parent_pid"];
	        this.name = source["name"];
	        this.threads = source["threads"];
	    }
	}
	export class ProcessList {
	    success: boolean;
	    processes: ProcessInfo[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ProcessList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.processes = this.convertValues(source["processes"], ProcessInfo);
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
	export class ProjectResult {
	    success: boolean;
	    path: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ProjectResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.path = source["path"];
	        this.error = source["error"];
	    }
	}
	export class PurchaseReport {
	    success: boolean;
	    findings: GateFinding[];
	    categories: string[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new PurchaseReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.findings = this.convertValues(source["findings"], GateFinding);
	        this.categories = source["categories"];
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
	
	export class RegionList {
	    success: boolean;
	    regions: MemoryRegion[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new RegionList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.regions = this.convertValues(source["regions"], MemoryRegion);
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
	export class ResourceChangeResult {
	    success: boolean;
	    message: string;
	    new_hash: string;
	    resource: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ResourceChangeResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.new_hash = source["new_hash"];
	        this.resource = source["resource"];
	        this.error = source["error"];
	    }
	}
	export class ResourceData {
	    success: boolean;
	    type: string;
	    name: string;
	    language: number;
	    size: number;
	    data_hex: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ResourceData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.type = source["type"];
	        this.name = source["name"];
	        this.language = source["language"];
	        this.size = source["size"];
	        this.data_hex = source["data_hex"];
	        this.error = source["error"];
	    }
	}
	export class ResourceEntry {
	    type_id: number;
	    type_name: string;
	    name_id: number;
	    name_string: string;
	    language_id: number;
	    language_name: string;
	    rva: number;
	    size: number;
	    file_offset: number;
	    code_page: number;
	    sha256: string;
	
	    static createFrom(source: any = {}) {
	        return new ResourceEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type_id = source["type_id"];
	        this.type_name = source["type_name"];
	        this.name_id = source["name_id"];
	        this.name_string = source["name_string"];
	        this.language_id = source["language_id"];
	        this.language_name = source["language_name"];
	        this.rva = source["rva"];
	        this.size = source["size"];
	        this.file_offset = source["file_offset"];
	        this.code_page = source["code_page"];
	        this.sha256 = source["sha256"];
	    }
	}
	export class ResourceList {
	    success: boolean;
	    resources: ResourceEntry[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new ResourceList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.resources = this.convertValues(source["resources"], ResourceEntry);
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
	export class RollbackResult {
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new RollbackResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.error = source["error"];
	    }
	}
	export class RvaResult {
	    success: boolean;
	    rva: string;
	    file_offset: string;
	    section: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new RvaResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.rva = source["rva"];
	        this.file_offset = source["file_offset"];
	        this.section = source["section"];
	        this.error = source["error"];
	    }
	}
	export class SectionData {
	    success: boolean;
	    name: string;
	    virtual_size: number;
	    raw_size: number;
	    data_hex: string;
	
	    static createFrom(source: any = {}) {
	        return new SectionData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.name = source["name"];
	        this.virtual_size = source["virtual_size"];
	        this.raw_size = source["raw_size"];
	        this.data_hex = source["data_hex"];
	    }
	}
	export class SectionInfo {
	    name: string;
	    virtual_address: number;
	    virtual_size: number;
	    raw_offset: number;
	    raw_size: number;
	    executable: boolean;
	    writable: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SectionInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.virtual_address = source["virtual_address"];
	        this.virtual_size = source["virtual_size"];
	        this.raw_offset = source["raw_offset"];
	        this.raw_size = source["raw_size"];
	        this.executable = source["executable"];
	        this.writable = source["writable"];
	    }
	}
	export class SectionList {
	    success: boolean;
	    sections: SectionInfo[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new SectionList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.sections = this.convertValues(source["sections"], SectionInfo);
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
	export class StringMatch {
	    offset: number;
	    encoding: string;
	    text: string;
	
	    static createFrom(source: any = {}) {
	        return new StringMatch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.offset = source["offset"];
	        this.encoding = source["encoding"];
	        this.text = source["text"];
	    }
	}
	export class StringResult {
	    success: boolean;
	    strings: string[];
	
	    static createFrom(source: any = {}) {
	        return new StringResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.strings = source["strings"];
	    }
	}
	export class StringResultEx {
	    success: boolean;
	    query: string;
	    matches: StringMatch[];
	    count: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new StringResultEx(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.query = source["query"];
	        this.matches = this.convertValues(source["matches"], StringMatch);
	        this.count = source["count"];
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
	export class StringTableResult {
	    success: boolean;
	    block_id: number;
	    strings: Record<string, string>;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new StringTableResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.block_id = source["block_id"];
	        this.strings = source["strings"];
	        this.error = source["error"];
	    }
	}
	export class TableInfo {
	    id: number;
	    name: string;
	    rows: number;
	
	    static createFrom(source: any = {}) {
	        return new TableInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.rows = source["rows"];
	    }
	}
	export class TableList {
	    success: boolean;
	    tables: TableInfo[];
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new TableList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.tables = this.convertValues(source["tables"], TableInfo);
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
	export class TargetInfo {
	    path: string;
	    sha256: string;
	    size: number;
	    arch: string;
	    subsystem: string;
	    entry_point_rva: string;
	    image_base: string;
	    loaded: boolean;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new TargetInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.sha256 = source["sha256"];
	        this.size = source["size"];
	        this.arch = source["arch"];
	        this.subsystem = source["subsystem"];
	        this.entry_point_rva = source["entry_point_rva"];
	        this.image_base = source["image_base"];
	        this.loaded = source["loaded"];
	        this.error = source["error"];
	    }
	}
	export class VersionResult {
	    success: boolean;
	    file_version: string;
	    product_version: string;
	    strings: Record<string, string>;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new VersionResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.file_version = source["file_version"];
	        this.product_version = source["product_version"];
	        this.strings = source["strings"];
	        this.error = source["error"];
	    }
	}

}

