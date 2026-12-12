#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const { isMainThread, parentPort, workerData, Worker } = require("worker_threads");
const bs = require("bitcoin-seed");

const CIPHER = "aes-256-gcm";
const MAGIC = Buffer.from("SECO");
const VERSION_TAG = "seco-v0-scrypt-aes";
const HEADER = 224;
const CHECKSUM = 32;
const METADATA = 256;
const OFFSET = HEADER + CHECKSUM + METADATA + 4;
const DEFAULT_WORKERS = Math.max(1, Math.min(os.availableParallelism?.() ?? os.cpus().length, Math.floor(os.freemem() / (64 * 1024 * 1024)), 16));
const WORD_COUNTS = new Set([12, 15, 18, 21, 24]);
const MAX_GUNZIP = 4 * 1024 * 1024;

function expand(file) {
    if (file === "~") return os.homedir();
    if (/^~[\\/]/.test(file)) return path.join(os.homedir(), file.slice(2));
    return file;
}

function parseArgs(argv) {
    const opts = { lists: [], passwords: [], concurrency: DEFAULT_WORKERS };
    const values = {
        "-l": "lists", "--list": "lists", "-p": "passwords", "--password": "passwords",
        "-s": "seed", "--seed": "seed", "-w": "walletDir", "--wallet-dir": "walletDir",
    };
    const bools = {
        "--stdin": "stdin", "-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet",
        "-h": "help", "--help": "help", "-V": "version", "--version": "version",
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        const name = values[arg];
        if (name) {
            if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
            const value = argv[++i];
            const resolved = name === "passwords" ? value : expand(value);
            if (Array.isArray(opts[name])) opts[name].push(resolved);
            else opts[name] = resolved;
        } else if (bools[arg]) {
            opts[bools[arg]] = true;
        } else if (arg === "-c" || arg === "--concurrency") {
            const value = Number(argv[++i]);
            if (!Number.isInteger(value) || value < 1 || value > 64) throw new Error("concurrency must be 1-64");
            opts.concurrency = value;
        } else if (arg === "--") {
            opts.lists.push(...argv.slice(i + 1));
            break;
        } else if (arg.startsWith("-") && arg !== "-") {
            throw new Error(`unknown option: ${arg}`);
        } else {
            opts.lists.push(arg);
        }
    }
    return opts;
}

function helpText() {
    return `Exodus seed decryptor

Usage: node index.js [options] [wordlist...]

  -l, --list <file>       wordlist (repeatable, "-" for stdin)
  -p, --password <text>   extra candidate (repeatable)
  -s, --seed <file>       path to seed.seco
  -w, --wallet-dir <dir>  path to exodus.wallet
  -c, --concurrency <n>   workers (default ${DEFAULT_WORKERS}, max 64)
      --stdin             read candidates from stdin
  -j, --json              machine-readable result
  -q, --quiet             print only the mnemonic
  -h, --help              show help
  -V, --version           show version

The stored passphrase and list.txt / passwords.txt are used automatically.
`;
}

function defaultWalletDir() {
    if (process.platform === "win32") {
        return path.join(process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming"), "Exodus", "exodus.wallet");
    }
    if (process.platform === "darwin") {
        return path.join(os.homedir(), "Library", "Application Support", "Exodus", "exodus.wallet");
    }
    return path.join(os.homedir(), ".config", "Exodus", "exodus.wallet");
}

function locate(opts) {
    if (opts.seed) {
        const seedPath = path.resolve(opts.seed);
        return { seedPath, walletDir: opts.walletDir ? path.resolve(opts.walletDir) : path.dirname(seedPath) };
    }
    const walletDir = opts.walletDir ? path.resolve(opts.walletDir) : defaultWalletDir();
    return { seedPath: path.join(walletDir, "seed.seco"), walletDir };
}

function readStdin(idle) {
    process.stdin.setEncoding("utf8");
    return new Promise((resolve) => {
        let text = "";
        let timer;
        const finish = () => {
            clearTimeout(timer);
            process.stdin.pause();
            resolve(text);
        };
        const arm = () => {
            if (!idle) return;
            clearTimeout(timer);
            timer = setTimeout(finish, idle);
        };
        process.stdin.on("data", (chunk) => {
            text += chunk;
            arm();
        });
        process.stdin.once("end", finish);
        arm();
    });
}

async function collect(opts, walletDir) {
    const found = new Map();
    const add = (password, source) => {
        if (typeof password === "string" && password.length > 0 && !found.has(password)) {
            found.set(password, source);
        }
    };

    for (const password of opts.passwords) add(password, "command line");

    try {
        const stored = JSON.parse(fs.readFileSync(path.join(walletDir, "passphrase.json"), "utf8"));
        add(stored.passphrase, "stored passphrase");
    } catch {}

    const explicit = opts.lists.length > 0;
    const lists = [...opts.lists];
    if (!explicit) {
        for (const fallback of ["list.txt", "passwords.txt"]) {
            if (fs.existsSync(fallback)) lists.push(fallback);
        }
    }
    let autoStdin = false;
    if (opts.stdin) lists.push("-");
    else if (!explicit && !process.stdin.isTTY) {
        lists.push("-");
        autoStdin = true;
    }

    for (const file of lists) {
        try {
            const text = file === "-" ? await readStdin(autoStdin ? 300 : 0) : fs.readFileSync(file, "utf8");
            for (const password of text.replace(/^\uFEFF/, "").split(/\r?\n/)) add(password.trim(), file === "-" ? "stdin" : file);
        } catch (error) {
            if (file !== "-" || opts.stdin) throw new Error(`cannot read ${file}: ${error.message}`);
        }
    }
    return [...found].map(([password, source]) => ({ password, source }));
}

function parseSeco(file) {
    if (file.length < OFFSET) throw new Error("SECO file is truncated");
    if (!file.subarray(0, 4).equals(MAGIC)) throw new Error("not a SECO file");

    const tagLength = file[12];
    const tag = file.toString("utf8", 13, 13 + tagLength);
    if (tag && tag !== VERSION_TAG) throw new Error(`unsupported format: ${tag}`);

    const metadata = file.subarray(HEADER + CHECKSUM, HEADER + CHECKSUM + METADATA);
    const cipher = metadata.toString("utf8", 44, 76).split("\0")[0];
    if (cipher !== CIPHER) throw new Error(`unsupported cipher: ${cipher || "unknown"}`);

    const n = metadata.readUInt32BE(32);
    const r = metadata.readUInt32BE(36);
    const p = metadata.readUInt32BE(40);
    if (n < 2 || (n & (n - 1)) !== 0 || n > 1 << 22) throw new Error(`invalid scrypt N=${n}`);
    if (r < 1 || r > 64) throw new Error(`invalid scrypt r=${r}`);
    if (p < 1 || p > 64) throw new Error(`invalid scrypt p=${p}`);
    const memory = 128 * n * r + 128 * r * p;

    const length = file.readUInt32BE(HEADER + CHECKSUM + METADATA);
    if (length === 0) throw new Error("encrypted payload is empty");
    if (OFFSET + length > file.length) throw new Error("encrypted payload is truncated");

    const bodyStart = HEADER + CHECKSUM + METADATA;
    const blob = file.subarray(OFFSET, OFFSET + length);
    const digest = crypto.createHash("sha256")
        .update(metadata)
        .update(file.subarray(bodyStart, OFFSET))
        .update(blob)
        .digest();
    const expected = file.subarray(HEADER, HEADER + CHECKSUM);
    if (!crypto.timingSafeEqual(digest, expected)) {
        throw new Error("SECO checksum mismatch; file is corrupted or modified");
    }

    return {
        salt: metadata.subarray(0, 32),
        blobKeyIv: metadata.subarray(76, 88),
        blobKeyTag: metadata.subarray(88, 104),
        blobKeyCiphertext: metadata.subarray(104, 136),
        blobIv: metadata.subarray(136, 148),
        blobTag: metadata.subarray(148, 164),
        blob,
        n,
        r,
        p,
        maxmem: Math.max(64 * 1024 * 1024, Math.ceil(memory * 1.25) + 1024 * 1024),
    };
}

function decrypt(fields, password) {
    const key = crypto.scryptSync(password, fields.salt, 32, {
        N: fields.n,
        r: fields.r,
        p: fields.p,
        maxmem: fields.maxmem,
    });
    try {
        const unwrap = crypto.createDecipheriv(CIPHER, key, fields.blobKeyIv);
        unwrap.setAuthTag(fields.blobKeyTag);
        let blobKey;
        try {
            blobKey = Buffer.concat([unwrap.update(fields.blobKeyCiphertext), unwrap.final()]);
            const decipher = crypto.createDecipheriv(CIPHER, blobKey, fields.blobIv);
            decipher.setAuthTag(fields.blobTag);
            return Buffer.concat([decipher.update(fields.blob), decipher.final()]);
        } catch {
            return null;
        } finally {
            blobKey?.fill(0);
        }
    } finally {
        key.fill(0);
    }
}

function extract(plaintext) {
    const parts = [];
    if (plaintext[0] === 0x1f && plaintext[1] === 0x8b) parts.push(plaintext);
    const length = plaintext.readUInt32BE(0);
    if (length > 0 && length + 4 <= plaintext.length) parts.push(plaintext.subarray(4, length + 4));
    parts.push(plaintext);

    for (const part of parts) {
        let raw;
        try {
            raw = zlib.gunzipSync(part, { maxOutputLength: MAX_GUNZIP });
        } catch {
            continue;
        }
        const mnemonic = decode(raw);
        if (mnemonic) return mnemonic;
    }
    if (plaintext.length >= 64) {
        const mnemonic = decode(plaintext);
        if (mnemonic) return mnemonic;
    }
    throw new Error("decrypted payload is not a seed");
}

function decode(raw) {
    try {
        const seed = bs.fromBuffer(raw);
        const words = seed.mnemonicString?.split(" ").length ?? 0;
        if (seed.mnemonicString && WORD_COUNTS.has(words)) return seed.mnemonicString;
    } catch {}
    return null;
}

function sequential(candidates, fields, flag) {
    for (let index = 0; index < candidates.length; index++) {
        if (Atomics.load(flag, 0)) break;
        const plaintext = decrypt(fields, candidates[index].password);
        if (plaintext) return { index, plaintext, tried: index + 1 };
    }
    return { index: -1, tried: candidates.length };
}

function parallel(candidates, fields, opts) {
    const counterBuffer = new SharedArrayBuffer(4);
    const flagBuffer = new SharedArrayBuffer(4);
    const counter = new Int32Array(counterBuffer);
    const flag = new Int32Array(flagBuffer);
    const count = Math.min(opts.concurrency, candidates.length);
    const workers = [];
    let done = 0;
    let finished = false;

    return new Promise((resolve) => {
        const settle = (result) => {
            if (finished) return;
            finished = true;
            clearInterval(timer);
            if (timer) process.stderr.write("\r\x1b[K");
            for (const worker of workers) worker.terminate();
            resolve(result);
        };

        const timer = process.stderr.isTTY && !opts.json && !opts.quiet
            ? setInterval(() => {
                process.stderr.write(`\r  tried ${Math.min(Atomics.load(counter, 0), candidates.length)}/${candidates.length}\x1b[K`);
            }, 250)
            : null;

        for (let i = 0; i < count; i++) {
            const worker = new Worker(__filename, {
                workerData: { kind: "crack", candidates: candidates.map((entry) => entry.password), fields, counter: counterBuffer, flag: flagBuffer },
            });
            workers.push(worker);
            worker.on("message", (message) => {
                const tried = Math.min(Atomics.load(counter, 0), candidates.length);
                if (message.type === "found") {
                    settle({ index: message.index, plaintext: Buffer.from(message.plaintext), tried: message.index + 1 });
                } else if (message.type === "fatal") {
                    settle({ index: -1, fatal: message.error, tried });
                }
            });
            worker.on("error", (error) => settle({ index: -1, fatal: error.message, tried: Math.min(Atomics.load(counter, 0), candidates.length) }));
            worker.on("exit", (code) => {
                const tried = Math.min(Atomics.load(counter, 0), candidates.length);
                if (code !== 0) settle({ index: -1, fatal: `worker exited with code ${code}`, tried });
                else if (++done === count) settle({ index: -1, tried });
            });
        }
    });
}

let stopFlag = null;

process.once("SIGINT", () => {
    if (!stopFlag) process.exit(130);
    Atomics.store(stopFlag, 0, 1);
});

function output(result, opts) {
    if (opts.json) {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
        return;
    }
    if (opts.quiet) {
        if (result.mnemonic) process.stdout.write(`${result.mnemonic}\n`);
        else process.stderr.write(`${result.error}\n`);
        return;
    }
    if (!result.mnemonic) {
        process.stderr.write(`\nError: ${result.error}\n`);
        return;
    }
    process.stdout.write([
        "",
        `  Seed file: ${result.seedPath}`,
        `  Password : ${result.password} (${result.passwordSource})`,
        `  Mnemonic : ${result.mnemonic}`,
        `  Words    : ${result.words}`,
        `  Tried    : ${result.tried} in ${(result.timeMs / 1000).toFixed(2)}s`,
        "",
    ].join("\n") + "\n");
}

async function main() {
    let opts;
    try {
        opts = parseArgs(process.argv.slice(2));
    } catch (error) {
        process.stderr.write(`error: ${error.message}\n\n${helpText()}`);
        process.exitCode = 2;
        return;
    }
    if (opts.version) {
        process.stdout.write("2.0.0\n");
        return;
    }
    if (opts.help) {
        process.stdout.write(helpText());
        return;
    }

    const result = { success: false, seedPath: null, password: null, passwordSource: null, mnemonic: null, words: 0, tried: 0, timeMs: 0, error: null };
    const started = Date.now();

    try {
        const { seedPath, walletDir } = locate(opts);
        result.seedPath = seedPath;

        let file;
        try {
            file = fs.readFileSync(seedPath);
        } catch (error) {
            throw new Error(error.code === "ENOENT" ? `seed.seco not found at ${seedPath}` : `cannot read seed: ${error.message}`);
        }

        const fields = parseSeco(file);
        const candidates = await collect(opts, walletDir);
        if (candidates.length === 0) throw new Error("no password candidates; use --password, --list or --stdin");

        const flag = new Int32Array(new SharedArrayBuffer(4));
        stopFlag = flag;
        const outcome = opts.concurrency === 1 || candidates.length <= 2
            ? sequential(candidates, fields, flag)
            : await parallel(candidates, fields, opts);

        result.tried = outcome.tried;
        if (outcome.fatal) throw new Error(outcome.fatal);
        if (outcome.index < 0) throw new Error(`password not found among ${candidates.length} candidate(s)`);

        const mnemonic = extract(outcome.plaintext);
        outcome.plaintext.fill(0);
        Object.assign(result, {
            success: true,
            password: candidates[outcome.index].password,
            passwordSource: candidates[outcome.index].source,
            mnemonic,
            words: mnemonic.split(" ").length,
        });
    } catch (error) {
        result.error = error.message;
    } finally {
        stopFlag = null;
        result.timeMs = Date.now() - started;
    }

    output(result, opts);
    process.exitCode = result.success ? 0 : 1;
}

function runWorker() {
    const candidates = workerData.candidates;
    const counter = new Int32Array(workerData.counter);
    const flag = new Int32Array(workerData.flag);
    for (;;) {
        if (Atomics.load(flag, 0)) return;
        const index = Atomics.add(counter, 0, 1);
        if (index >= candidates.length) return void parentPort.postMessage({ type: "done" });
        let plaintext;
        try {
            plaintext = decrypt(workerData.fields, candidates[index]);
        } catch (error) {
            Atomics.store(flag, 0, 1);
            return void parentPort.postMessage({ type: "fatal", error: error.message });
        }
        if (plaintext) {
            Atomics.store(flag, 0, 1);
            return void parentPort.postMessage({ type: "found", index, plaintext });
        }
    }
}

for (const stream of [process.stdout, process.stderr]) {
    stream.on("error", (error) => {
        if (error.code === "EPIPE") process.exit(0);
    });
}

if (isMainThread) {
    main().catch((error) => {
        process.stderr.write(`critical error: ${error.stack || error.message}\n`);
        process.exitCode = 1;
    });
} else if (workerData?.kind === "crack") {
    runWorker();
}
