```
import * as frida from "frida";
import * as fs from "node:fs";
import * as path from "node:path";

const SANDBOX_FS_ROOT = path.resolve("./sandbox_fs");
const VIRTUAL_REG_INI = path.resolve("./virtual_reg.ini");

type VirtualReg = Record<string, Record<string, string>>;

// Parse human-readable INI into nested JS object
function loadIniRegistry(filePath: string): VirtualReg {
    if (!fs.existsSync(filePath)) {
        fs.writeFileSync(filePath, "; Virtual Registry (Edit values freely)\n", "utf8");
        return {};
    }
    const content = fs.readFileSync(filePath, "utf8");
    const reg: VirtualReg = {};
    let currentSection = "";

    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith(";") || line.startsWith("#")) continue;

        if (line.startsWith("[") && line.endsWith("]")) {
            currentSection = line.slice(1, -1);
            if (!reg[currentSection]) reg[currentSection] = {};
        } else if (currentSection && line.includes("=")) {
            const eqIdx = line.indexOf("=");
            const key = line.slice(0, eqIdx).trim().replace(/^"|"$/g, "");
            let val = line.slice(eqIdx + 1).trim();
            if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
            reg[currentSection][key] = val;
        }
    }
    return reg;
}

// Save JS object back to clean, editable INI format
function saveIniRegistry(filePath: string, reg: VirtualReg) {
    const lines: string[] = ["; Virtual Registry - Managed by Bun+Frida Sandbox\n"];
    for (const [section, values] of Object.entries(reg)) {
        lines.push(`[${section}]`);
        for (const [k, v] of Object.entries(values)) {
            const formattedVal = v.startsWith("dword:") ? v : `"${v}"`;
            const formattedKey = k === "@" ? "@" : `"${k}"`;
            lines.push(`${formattedKey}=${formattedVal}`);
        }
        lines.push("");
    }
    fs.writeFileSync(filePath, lines.join("\n"), "utf8");
}

let virtualReg = loadIniRegistry(VIRTUAL_REG_INI);
fs.mkdirSync(SANDBOX_FS_ROOT, { recursive: true });

const agentCode = await Bun.file("./agent.js").text();
const activePids = new Set<number>();

async function instrumentProcess(device: frida.Device, pid: number, label: string) {
    activePids.add(pid);
    try {
        const session = await device.attach(pid);
        await session.enableChildGating();

        const script = await session.createScript(agentCode);

        script.message.connect((message) => {
            if (message.type === "send") {
                const payload = message.payload;

                if (payload.type === "ensure_dir") {
                    fs.mkdirSync(path.dirname(payload.path), { recursive: true });
                } else if (payload.type === "fs_redirect") {
                    console.log(`[FS]  ${payload.from} -> ${payload.to}`);
                } else if (payload.type === "reg_write") {
                    console.log(`[REG] [${payload.path}] ${payload.name} = ${payload.value}`);
                    virtualReg = payload.virtualReg;
                    saveIniRegistry(VIRTUAL_REG_INI, virtualReg);
                } else if (payload.type === "reg_sync") {
                    virtualReg = payload.virtualReg;
                    saveIniRegistry(VIRTUAL_REG_INI, virtualReg);
                }
            } else if (message.type === "error") {
                console.error(`[PID ${pid} Error]`, message.stack);
            }
        });

        await script.load();

        // Send initial INI state and sandbox path before resuming the process
        script.post({
            type: "init_config",
            payload: { sandboxFsRoot: SANDBOX_FS_ROOT, virtualReg }
        });

        session.detached.connect(() => {
            activePids.delete(pid);
            if (activePids.size === 0) process.exit(0);
        });

        await device.resume(pid);
        console.log(`[*] Virtualized ${label} (PID: ${pid})`);
    } catch (err) {
        console.error(`[!] Failed on PID ${pid}:`, err);
        activePids.delete(pid);
    }
}

async function main() {
    const targetExe = process.argv[2];
    if (!targetExe) {
        console.error("Usage: bun run launcher.ts <path-to-exe> [args...]");
        process.exit(1);
    }

    const device = await frida.getLocalDevice();

    device.childAdded.connect(async (child) => {
        await instrumentProcess(device, child.pid, `Child (${child.identifier || "subprocess"})`);
    });

    const rootPid = await device.spawn([targetExe, ...process.argv.slice(3)]);
    await instrumentProcess(device, rootPid, "Root Process");
}

main().catch(console.error);
```
```
// Receive sandbox configuration from Bun at startup
let config = {
    sandboxFsRoot: "",
    virtualReg: {} // Parsed INI structure: { "HKEY_CURRENT_USER\\Software\\App": { "ValueName": { type: "REG_SZ", data: "Hello" } } }
};

recv("init_config", (msg) => {
    config = msg.payload;
});

// ============================================================================
// PART 1: FILESYSTEM PATH REDIRECTION (CreateFileW)
// ============================================================================
const kernel32 = Module.load("kernel32.dll");
const CreateFileWPtr = kernel32.findExportByName("CreateFileW");

// Directories to redirect into sandbox_fs/ (case-insensitive prefixes)
const REDIRECT_PREFIXES = [
    "c:\\programdata\\",
    "c:\\users\\"
];

function rewriteFilePath(origPath) {
    if (!origPath || !config.sandboxFsRoot) return null;

    // Strip Win32 extended-length prefix if present (\\?\)
    let cleanPath = origPath.startsWith("\\\\?\\") ? origPath.slice(4) : origPath;
    const lower = cleanPath.toLowerCase();

    // Avoid double-redirecting paths already inside our sandbox
    if (lower.startsWith(config.sandboxFsRoot.toLowerCase())) return null;

    // Redirect AppData or ProgramData paths into sandbox_fs/
    const shouldRedirect = REDIRECT_PREFIXES.some(prefix => lower.startsWith(prefix)) &&
        (lower.includes("\\appdata\\") || lower.startsWith("c:\\programdata\\"));

    if (shouldRedirect) {
        // Turn "C:\Users\Alice\AppData\Roaming\MyApp\cfg.dat" -> "<sandboxFsRoot>\C\Users\Alice\AppData\Roaming\MyApp\cfg.dat"
        const relativePath = cleanPath.replace(":", "");
        return `${config.sandboxFsRoot}\\${relativePath}`;
    }
    return null;
}

if (CreateFileWPtr) {
    Interceptor.attach(CreateFileWPtr, {
        onEnter(args) {
            if (args[0].isNull()) return;
            const origPath = args[0].readUtf16String();
            const redirected = rewriteFilePath(origPath);

            if (redirected) {
                // Tell Bun to ensure parent directories exist before Windows opens the file
                send({ type: "ensure_dir", path: redirected });
                
                // Allocate persistent UTF-16 string in target memory and swap pointer
                this.newPathPtr = Memory.allocUtf16String(redirected);
                args[0] = this.newPathPtr;
                send({ type: "fs_redirect", from: origPath, to: redirected });
            }
        }
    });
}

// ============================================================================
// PART 2: REGISTRY REDIRECTION (INI-Backed Virtual Registry)
// ============================================================================
const advapi32 = Module.load("advapi32.dll");

const ERROR_SUCCESS = 0;
const ERROR_MORE_DATA = 234;
const REG_SZ = 1;
const REG_DWORD = 4;

const HKEY_MAP = {
    "0x80000000": "HKEY_CLASSES_ROOT",
    "0x80000001": "HKEY_CURRENT_USER",
    "0x80000002": "HKEY_LOCAL_MACHINE",
    "0x80000003": "HKEY_USERS",
    "0x80000005": "HKEY_CURRENT_CONFIG"
};

// Tracks both real HKEYs and virtual-only HKEYs (dummy pointers >= 0x13370000)
const handleTracker = {};
let nextVirtualHandle = 0x13370000;

function resolveHive(hKeyPtr) {
    const keyVal = "0x" + (hKeyPtr.toUInt32() >>> 0).toString(16);
    if (HKEY_MAP[keyVal]) return HKEY_MAP[keyVal];
    return handleTracker[hKeyPtr.toString()] || null;
}

function isVirtualHandle(hKeyPtr) {
    return (hKeyPtr.toUInt32() >>> 0) >= 0x13370000;
}

// Hook RegOpenKeyExW & RegCreateKeyExW
function hookRegOpenCreate(funcName, isCreate) {
    const ptr = advapi32.findExportByName(funcName);
    if (!ptr) return;

    const origFunc = new NativeFunction(ptr, 'long',
        isCreate
            ? ['pointer', 'pointer', 'uint32', 'pointer', 'uint32', 'uint32', 'pointer', 'pointer', 'pointer']
            : ['pointer', 'pointer', 'uint32', 'uint32', 'pointer']
    );

    Interceptor.replace(ptr, new NativeCallback(function (...args) {
        const hKey = args[0];
        const lpSubKey = args[1];
        const phkResult = isCreate ? args[7] : args[4];

        const hive = resolveHive(hKey);
        const subKey = lpSubKey.isNull() ? "" : lpSubKey.readUtf16String();
        const fullPath = hive ? (subKey ? `${hive}\\${subKey}` : hive) : null;

        // If creating a key, or opening a key that exists in our virtual_reg.ini:
        if (fullPath && (isCreate || config.virtualReg[fullPath])) {
            const vHandle = ptr(nextVirtualHandle++);
            handleTracker[vHandle.toString()] = fullPath;
            if (!phkResult.isNull()) phkResult.writePointer(vHandle);

            if (isCreate && !config.virtualReg[fullPath]) {
                config.virtualReg[fullPath] = {};
                send({ type: "reg_sync", virtualReg: config.virtualReg });
            }
            return ERROR_SUCCESS;
        }

        // Otherwise, pass through to real Windows Registry and track handle
        const status = origFunc(...args);
        if (status === ERROR_SUCCESS && fullPath && !phkResult.isNull()) {
            const realHandle = phkResult.readPointer().toString();
            handleTracker[realHandle] = fullPath;
        }
        return status;
    }, 'long', isCreate
        ? ['pointer', 'pointer', 'uint32', 'pointer', 'uint32', 'uint32', 'pointer', 'pointer', 'pointer']
        : ['pointer', 'pointer', 'uint32', 'uint32', 'pointer']
    ));
}

// Hook RegSetValueExW (Intercept writes and save to virtual_reg.ini)
const RegSetValueExWPtr = advapi32.findExportByName("RegSetValueExW");
if (RegSetValueExWPtr) {
    const origSetValue = new NativeFunction(RegSetValueExWPtr, 'long', ['pointer', 'pointer', 'uint32', 'uint32', 'pointer', 'uint32']);

    Interceptor.replace(RegSetValueExWPtr, new NativeCallback(function (hKey, lpValueName, reserved, dwType, lpData, cbData) {
        const keyPath = resolveHive(hKey);
        if (keyPath) {
            const valName = lpValueName.isNull() ? "@" : (lpValueName.readUtf16String() || "@");
            let parsedData = "";

            if (dwType === REG_DWORD && !lpData.isNull()) {
                parsedData = `dword:${lpData.readU32().toString(16).padStart(8, "0")}`;
            } else if (dwType === REG_SZ && !lpData.isNull()) {
                parsedData = lpData.readUtf16String();
            } else {
                parsedData = `hex(${dwType}):...`;
            }

            if (!config.virtualReg[keyPath]) config.virtualReg[keyPath] = {};
            config.virtualReg[keyPath][valName] = parsedData;

            send({ type: "reg_write", path: keyPath, name: valName, value: parsedData, virtualReg: config.virtualReg });
            return ERROR_SUCCESS;
        }
        return origSetValue(hKey, lpValueName, reserved, dwType, lpData, cbData);
    }, 'long', ['pointer', 'pointer', 'uint32', 'uint32', 'pointer', 'uint32']));
}

// Hook RegQueryValueExW (Serve from virtual_reg.ini first, fallback to real registry)
const RegQueryValueExWPtr = advapi32.findExportByName("RegQueryValueExW");
if (RegQueryValueExWPtr) {
    const origQueryValue = new NativeFunction(RegQueryValueExWPtr, 'long', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']);

    Interceptor.replace(RegQueryValueExWPtr, new NativeCallback(function (hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) {
        const keyPath = resolveHive(hKey);
        const valName = lpValueName.isNull() ? "@" : (lpValueName.readUtf16String() || "@");

        // Check if value exists in virtual_reg.ini
        if (keyPath && config.virtualReg[keyPath] && config.virtualReg[keyPath][valName] !== undefined) {
            const rawVal = config.virtualReg[keyPath][valName];

            if (rawVal.startsWith("dword:")) {
                const num = parseInt(rawVal.slice(6), 16) >>> 0;
                if (!lpType.isNull()) lpType.writeU32(REG_DWORD);
                if (!lpcbData.isNull()) {
                    const bufSize = lpcbData.readU32();
                    lpcbData.writeU32(4);
                    if (!lpData.isNull()) {
                        if (bufSize < 4) return ERROR_MORE_DATA;
                        lpData.writeU32(num);
                    }
                }
                return ERROR_SUCCESS;
            } else {
                // Treat as REG_SZ UTF-16 string
                const strBytes = (rawVal.length + 1) * 2;
                if (!lpType.isNull()) lpType.writeU32(REG_SZ);
                if (!lpcbData.isNull()) {
                    const bufSize = lpcbData.readU32();
                    lpcbData.writeU32(strBytes);
                    if (!lpData.isNull()) {
                        if (bufSize < strBytes) return ERROR_MORE_DATA;
                        lpData.writeUtf16String(rawVal);
                    }
                }
                return ERROR_SUCCESS;
            }
        }

        // If handle is virtual-only (not in real registry), return ERROR_FILE_NOT_FOUND (2)
        if (isVirtualHandle(hKey)) return 2;

        return origQueryValue(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    }, 'long', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']));
}

hookRegOpenCreate("RegOpenKeyExW", false);
hookRegOpenCreate("RegCreateKeyExW", true);
```
```
import * as frida from "frida";

const agentCode = `
const advapi32 = Module.load("advapi32.dll");

const HKEY_MAP = {
    "0x80000000": "HKEY_CLASSES_ROOT",
    "0x80000001": "HKEY_CURRENT_USER",
    "0x80000002": "HKEY_LOCAL_MACHINE",
    "0x80000003": "HKEY_USERS",
    "0x80000005": "HKEY_CURRENT_CONFIG"
};

const handleTracker = {};

function resolveHive(hKeyPtr) {
    const keyVal = "0x" + (hKeyPtr.toUInt32() >>> 0).toString(16);
    if (HKEY_MAP[keyVal]) return HKEY_MAP[keyVal];
    return handleTracker[hKeyPtr.toString()] || "HANDLE(" + hKeyPtr + ")";
}

function hookKeyAccess(funcName, isUnicode, isCreate) {
    const funcPtr = advapi32.findExportByName(funcName);
    if (!funcPtr) return;

    Interceptor.attach(funcPtr, {
        onEnter(args) {
            const hive = resolveHive(args[0]);
            const subKey = args[1].isNull() ? "" : (isUnicode ? args[1].readUtf16String() : args[1].readAnsiString());
            this.fullPath = subKey ? hive + "\\\\" + subKey : hive;
            this.phkResult = isCreate ? args[7] : args[4];

            send({ type: "reg_key", action: isCreate ? "CREATE" : "OPEN", path: this.fullPath });
        },
        onLeave(retval) {
            if (retval.toInt32() === 0 && !this.phkResult.isNull()) {
                handleTracker[this.phkResult.readPointer().toString()] = this.fullPath;
            }
        }
    });
}

hookKeyAccess("RegOpenKeyExW", true, false);
hookKeyAccess("RegOpenKeyExA", false, false);
hookKeyAccess("RegCreateKeyExW", true, true);
hookKeyAccess("RegCreateKeyExA", false, true);
`;

// Track active instrumented PIDs so the launcher stays alive until all processes exit
const activePids = new Set<number>();

async function instrumentProcess(device: frida.Device, pid: number, label: string) {
    activePids.add(pid);
    console.log(`[*] Attaching to ${label} (PID: ${pid})`);

    try {
        const session = await device.attach(pid);

        // 1. Enable child gating on THIS process so grandchildren are also caught
        await session.enableChildGating();

        // 2. Load the Frida agent script
        const script = await session.createScript(agentCode);
        script.message.connect((message) => {
            if (message.type === "send") {
                const payload = message.payload;
                console.log(`[PID ${pid}] [${payload.action}] ${payload.path}`);
            } else if (message.type === "error") {
                console.error(`[PID ${pid} Error] ${message.stack}`);
            }
        });

        await script.load();

        // 3. Clean up when this specific process exits
        session.detached.connect((reason) => {
            console.log(`[*] Detached from PID ${pid} (Reason: ${reason})`);
            activePids.delete(pid);
            if (activePids.size === 0) {
                console.log("[*] All processes in tree have exited. Exiting launcher.");
                process.exit(0);
            }
        });

        // 4. Resume the suspended process (works for both spawned root & gated children)
        await device.resume(pid);
        console.log(`[*] Resumed PID ${pid}`);
    } catch (err) {
        console.error(`[!] Failed to instrument PID ${pid}:`, err);
        activePids.delete(pid);
    }
}

async function main() {
    const targetExe = process.argv[2] || "C:\\Windows\\notepad.exe";
    const targetArgs = process.argv.slice(3);

    const device = await frida.getLocalDevice();

    // Listen for ANY child process created by an instrumented process
    device.childAdded.connect(async (child) => {
        console.log(`\n[+] Child process intercepted! PID: ${child.pid}, Parent PID: ${child.parentPid}, Origin: ${child.origin}`);
        await instrumentProcess(device, child.pid, `Child (${child.identifier || child.path || "subprocess"})`);
    });

    console.log(`[*] Spawning root executable: ${targetExe}`);
    const rootPid = await device.spawn([targetExe, ...targetArgs]);
    await instrumentProcess(device, rootPid, "Root Process");
}

main().catch(console.error);

```
