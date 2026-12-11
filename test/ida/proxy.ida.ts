//
//  proxy.ida.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-10
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Opens a freshly compiled fixture in a headless IDA (idat64) with ida/proxy.py,
//  like IdaBootstrap does with ida64, and calls the proxy through the extension's
//  API client. Needs IDA Pro and clang: run with `npm run test:ida`, and set
//  IDA_PATH to use an ida64.app other than /Applications/IDA Pro/ida64.app.
//

import * as assert from 'assert';
import { ChildProcess, execFileSync, spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { afterAll, beforeAll, suite, test } from 'vitest';
import { IDAClient } from '../../src/api/client';
import Endpoint from '../../src/api/endpoints';
import IDATokenType, { IDATokenInfo } from '../../src/api/ida';
import IdaBootstrap from '../../src/bootstrap/ida';
import { errorMessages } from './vscode-stub';

const idaApp = process.env.IDA_PATH ?? '/Applications/IDA Pro/ida64.app';
const idat = path.join(idaApp, 'Contents/MacOS/idat64');
const proxyScript = path.resolve(__dirname, '../../ida/proxy.py');
const fixtureSource = path.join(__dirname, 'fixture.m');

function reasonToSkip(): string | undefined {
    if (process.platform != 'darwin') {
        return 'they only run on macOS';
    }
    if (!fs.existsSync(idat)) {
        return `there is no idat64 in ${idaApp}; set IDA_PATH to an ida64.app`;
    }
    try {
        execFileSync('clang', ['--version'], { stdio: 'ignore' });
    } catch {
        return 'clang is not installed';
    }
    return undefined;
}

/** The extension's client, plus endpoints it doesn't call yet */
class TestClient extends IDAClient {
    call<T>(endpoint: string, body: object = {}): Promise<T> {
        return this.post<T>(endpoint, body);
    }
}

interface IDAProcess {
    process: ChildProcess;
    exited: Promise<number | null>;
}

interface IDASession extends IDAProcess {
    ida: TestClient;
}

const processes: IDAProcess[] = [];

function isRunning(child: ChildProcess): boolean {
    return child.exitCode === null && child.signalCode === null;
}

function rejectAfter(seconds: number, message: () => string): Promise<never> {
    return new Promise((_, reject) => setTimeout(() => reject(new Error(message())), seconds * 1000).unref());
}

function logTail(log: string): string {
    return fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').slice(-40).join('\n') : '(no log)';
}

/** Open a binary or database in idat64 with the proxy script, and wait for the proxy to call back. */
async function openInIDA(file: string, newDatabase: boolean): Promise<IDASession> {
    const log = `${file}.log`;
    const callback = IdaBootstrap.serveNewClient(file);
    const callbackPort: number = IdaBootstrap['callbackPortForPath'](file);

    // The same arguments as IdaBootstrap, plus a log file
    const args = [...(newDatabase ? ['-c'] : []), `-S${proxyScript}`, `-L${log}`, '-A', file];
    const child = spawn(idat, args, {
        env: { ...process.env, TVHEADLESS: '1', EXT_PORT: callbackPort.toString() },
        stdio: 'ignore',
    });

    const exited = new Promise<number | null>((resolve, reject) => {
        child.once('exit', resolve);
        child.once('error', reject);
    });
    processes.push({ process: child, exited });

    const port = await Promise.race([
        callback,
        exited.then(code => {
            throw new Error(`IDA exited with ${code} before the proxy called back:\n${logTail(log)}`);
        }),
        rejectAfter(240, () => `The proxy did not call back:\n${logTail(log)}`),
    ]);

    return { ida: new TestClient({ scheme: 'ida', port, process: child, file }), process: child, exited };
}

async function shutDown(session: IDASession, save: boolean) {
    await session.ida.shutdown(save);
    const code = await Promise.race([session.exited, rejectAfter(60, () => 'IDA did not exit after /shutdown')]);
    assert.strictEqual(code, 0);
}

function without<T>(array: T[], index: number): T[] {
    return array.filter((_, i) => i != index);
}

/** The zero-based line and column of the first group of the first match of `regex` on a line of `code`. */
function position(code: string, regex: RegExp): { lineno: number, col: number } {
    for (const [lineno, line] of code.split('\n').entries()) {
        const match = regex.exec(line);
        if (match) {
            return { lineno, col: match.index + match[0].indexOf(match[1]) };
        }
    }

    throw new Error(`No line matches ${regex} in:\n${code}`);
}

const skip = reasonToSkip();
if (skip) {
    // Vitest doesn't show what a skipped file logs to the console
    process.stderr.write(`Skipping the IDA tests: ${skip}\n`);
}

suite.skipIf(skip)('IDA proxy in idat64', () => {
    let workDir: string;
    let session: IDASession;
    let ida: TestClient;

    let mainAddr: number, addAddr: number, reportAddr: number;
    let mainCode: string, addCode: string;

    const token = (funcAddr: number, code: string, regex: RegExp): Promise<IDATokenInfo> => {
        return ida.getTokenInfoAtPosition({ funcAddr, ...position(code, regex) });
    };

    beforeAll(async () => {
        // Write the database and logs to a folder of our own, not the user's temporary folder
        workDir = fs.mkdtempSync(path.join(__dirname, '.work-'));
        const binary = path.join(workDir, 'fixture');

        // Without selector stubs, the code using a selector references its selref directly
        execFileSync('clang', [
            '-O1', '-arch', 'arm64', '-fobjc-arc', '-fno-objc-msgsend-selector-stubs',
            '-framework', 'Foundation', '-o', binary, fixtureSource,
        ]);

        session = await openInIDA(binary, true);
        ida = session.ida;
    }, 300_000);

    afterAll(async () => {
        const leftover = processes.filter(p => isRunning(p.process));
        for (const { process: child, exited } of leftover) {
            child.kill('SIGKILL');
            await exited.catch(() => undefined);
        }
        if (workDir) {
            fs.rmSync(workDir, { recursive: true, force: true });
        }

        assert.strictEqual(leftover.length, 0, 'idat64 was still running and had to be killed');
    });

    test('lists segments', async () => {
        const segments = (await ida.listSegments()).map(s => s.name);
        for (const name of ['__text', '__cstring', '__cfstring', '__objc_methname', '__objc_selrefs']) {
            assert.ok(segments.includes(name), `${name} is missing from ${segments}`);
        }
    });

    test('lists procedures', async () => {
        const procs = await ida.listProcedures();
        const address = (name: string) => {
            const proc = procs.find(p => p.name == name);
            assert.ok(proc, `${name} is missing from ${procs.map(p => p.name)}`);
            assert.strictEqual(proc.segment, '__text');
            return proc.address;
        };

        mainAddr = address('_main');
        addAddr = address('-[TSFixture addNumber:to:]');
        reportAddr = address('_report');

        const inText = await ida.listProcedures('__text');
        assert.ok(inText.length > 0 && inText.every(p => p.segment == '__text'));
        assert.ok(inText.some(p => p.address == mainAddr));
    });

    test('decompiles procedures', async () => {
        mainCode = await ida.decompileProcedure(mainAddr);
        addCode = await ida.decompileProcedure(addAddr);

        assert.match(mainCode, /^int __fastcall main\(int argc, const char \*\*argv, const char \*\*envp\)$/m);
        assert.match(mainCode, /^ {2}report\($/m, 'The call to report() should span several lines');
        assert.match(mainCode, /\bNSLog\(/);
        assert.match(addCode, /^int __cdecl -\[TSFixture addNumber:to:\]\(TSFixture \*self, SEL a2, int a3, int a4\)$/m);
        assert.match(addCode, /^ {2}else$/m);
    });

    test('lists C strings and CFStrings', async () => {
        const strings = await ida.listStrings();
        assert.ok(strings.every(s => typeof s.label == 'string' && s.label.length > 0));

        const segment = (label: string) => strings.find(s => s.label == label)?.segment;
        assert.strictEqual(segment('Hello, fixture!'), '__cstring');
        assert.strictEqual(segment('Fixture title'), '__cfstring');
        // Characters that aren't printable are escaped
        assert.strictEqual(segment('Tabs\\tand\\nnewlines café'), '__cstring');
    });

    test('lists selectors and the code using them', async () => {
        const selectors = await ida.listSelectors();
        const selector = selectors.find(s => s.label == 'addNumber:to:');
        assert.ok(selector, `addNumber:to: is missing from ${selectors.map(s => s.label)}`);
        assert.strictEqual(selector.segment, '__objc_methname');
        assert.ok(selectors.some(s => s.label == 'setTitle:'));

        const refs = await ida.listSelrefs(selector.address);
        assert.strictEqual(refs.length, 1);
        assert.strictEqual(refs[0].functionAddress, mainAddr);
        assert.strictEqual(refs[0].functionName, '_main');
        assert.strictEqual(refs[0].lineNumber, position(mainCode, /("addNumber:to:")/).lineno + 1);
    });

    test('describes the symbol or variable under the cursor', async () => {
        const symbol = await token(mainAddr, mainCode, /^ {2}(report)\($/);
        assert.strictEqual(symbol.type, IDATokenType.symbol);
        assert.strictEqual(symbol.data.name, '_report');
        assert.strictEqual(symbol.data.obj_ea, reportAddr);
        assert.match(symbol.data.type, /^__int64 __fastcall\(.+\)$/);

        const variable = await token(mainAddr, mainCode, /^ {2}(v\d+) = objc_msgSend\(\w+, "addNumber:to:"/);
        assert.strictEqual(variable.type, IDATokenType.variable);
        assert.match(variable.data.name!, /^v\d+$/);
        assert.ok(variable.data.lvar >= 0);
        assert.strictEqual(variable.data.type, 'id');
    });

    test('lists cross references to symbols and variables', async () => {
        const refs = await ida.listXrefs(reportAddr);
        const call = refs.find(r => r.functionAddress == mainAddr);
        assert.ok(call, `No xref from main in ${JSON.stringify(refs)}`);
        assert.strictEqual(call.functionName, '_main');
        assert.strictEqual(call.lineNumber, position(mainCode, /^ {2}(report)\($/).lineno + 1);
        assert.strictEqual(call.lineContent, 'report(');

        const variable = await token(mainAddr, mainCode, /^ {2}(v\d+) = objc_msgSend\(\w+, "addNumber:to:"/);
        const uses = await ida.listLvarXrefs(mainAddr, variable.data.lvar);
        // Its assignment, and its uses as an argument to report() and NSLog()
        assert.strictEqual(uses.length, 3);
        for (const use of uses) {
            assert.strictEqual(use.functionAddress, mainAddr);
            assert.match(use.lineContent, new RegExp(`\\b${variable.data.name}\\b`));
        }
    });

    test('locates functions by name and address', async () => {
        assert.strictEqual((await ida.locate('main'))?.functionAddress, mainAddr);
        assert.strictEqual((await ida.locate('_report'))?.functionAddress, reportAddr);
        assert.strictEqual((await ida.locate(addAddr))?.functionAddress, addAddr);
        assert.strictEqual(await ida.locate('no_such_function'), undefined);
    });

    test('symbolicates, disassembles and dumps lines', async () => {
        assert.strictEqual(await ida.call(Endpoint.symbolForAddress, { addr: reportAddr }), '_report');
        const disassembly = await ida.call<string>(Endpoint.disassemble, { proc_address: reportAddr });
        assert.match(disassembly, /^\s*RET\b/m);

        const line = await ida.call<{ line: string, bytes: number[] }>('/line_data', { addr: mainAddr, line: 1 });
        assert.strictEqual(line.line, mainCode.split('\n')[1]);
        assert.ok(line.bytes.length > line.line.length && line.bytes.every(b => b >= 0 && b < 256));
    });

    test('returns errors', async () => {
        const isError = (pattern: RegExp) => (error: unknown) => pattern.test(String(error));
        errorMessages.length = 0;
        await assert.rejects(ida.call('/no_such_endpoint'), isError(/^Unknown endpoint: \/no_such_endpoint$/));
        await assert.rejects(ida.decompileProcedure(0), isError(/did not specify procedure address\nTraceback/));
        assert.strictEqual(errorMessages.length, 2);
    });

    test('adds and clears comments on the line they are for', async () => {
        const coveredLines = new Set<string>();

        for (const [funcAddr, code] of [[mainAddr, mainCode], [addAddr, addCode]] as const) {
            const lines = code.split('\n');
            const body = lines.indexOf('{');
            // The blank line after the local variable declarations
            const statements = lines.indexOf('');

            for (const [lineno, line] of lines.entries()) {
                const pos = { funcAddr, lineno };
                // The function's declaration, a warning, and local variable declarations
                if (lineno < body || (lineno > body && lineno < statements)) {
                    assert.strictEqual(await ida.addComment(pos, 'nope'), false, line);
                    continue;
                }
                if (!line.trim()) {
                    continue;
                }

                const comment = `comment on line ${lineno}`;
                assert.strictEqual(await ida.addComment(pos, comment), true, line);
                const commented = (await ida.decompileProcedure(funcAddr)).split('\n');
                assert.strictEqual(commented.length, lines.length);
                assert.ok(commented[lineno].startsWith(line), commented[lineno]);
                assert.match(commented[lineno].slice(line.length), new RegExp(`^ *// ${comment}$`));
                assert.deepStrictEqual(without(commented, lineno), without(lines, lineno));

                assert.strictEqual(await ida.clearComment(pos), true, line);
                assert.strictEqual(await ida.decompileProcedure(funcAddr), code);
                assert.strictEqual(await ida.clearComment(pos), false, line);
                coveredLines.add(line.trim());
            }
        }

        // The lines Add Comment used to put the comment on another line for
        for (const line of ['{', '}', 'else', 'report(', '(unsigned int)g_counter,']) {
            assert.ok(coveredLines.has(line), `No line like '${line}' was commented`);
        }

        // Kept in the saved database
        const returnLine = position(addCode, /^ {2}(return)/).lineno;
        assert.strictEqual(await ida.addComment({ funcAddr: addAddr, lineno: returnLine }, 'kept'), true);
    });

    test('renames local variables', async () => {
        const variable = await token(addAddr, addCode, /^ {2}(v\d+) = a4 \+ a3;$/);
        const other = await token(addAddr, addCode, /^ {4}(v\d+) = -1;$/);
        assert.strictEqual(variable.type, IDATokenType.variable);
        const oldName = new RegExp(`\\b${variable.data.name}\\b`);

        assert.strictEqual(await ida.renameLvar(addAddr, variable.data.lvar, 'sum'), true);
        const code = await ida.decompileProcedure(addAddr);
        assert.match(code, /^ {2}sum = a4 \+ a3;$/m);
        assert.doesNotMatch(code, oldName);

        // Names that aren't identifiers or are taken
        assert.strictEqual(await ida.renameLvar(addAddr, other.data.lvar, 'not valid'), false);
        assert.strictEqual(await ida.renameLvar(addAddr, other.data.lvar, 'sum'), false);

        // No name resets the variable's name
        assert.strictEqual(await ida.renameLvar(addAddr, variable.data.lvar), true);
        assert.match(await ida.decompileProcedure(addAddr), oldName);

        assert.strictEqual(await ida.renameLvar(addAddr, variable.data.lvar, 'sum'), true);
    });

    test('renames functions and globals', async () => {
        const report = await token(mainAddr, mainCode, /^ {2}(report)\($/);
        assert.strictEqual(await ida.renameSymbol(report.data.obj_ea, 'print_report'), true);
        assert.match(await ida.decompileProcedure(mainAddr), /^ {2}print_report\($/m);
        assert.ok((await ida.listProcedures()).some(p => p.name == 'print_report' && p.address == reportAddr));

        // Names that are invalid or taken
        assert.strictEqual(await ida.renameSymbol(reportAddr, 'not valid!'), false);
        assert.strictEqual(await ida.renameSymbol(reportAddr, '_main'), false);

        const code = await ida.decompileProcedure(addAddr);
        const counter = await token(addAddr, code, /^ {2}(g_counter) \+= /);
        assert.strictEqual(counter.type, IDATokenType.symbol);
        assert.strictEqual(await ida.renameSymbol(counter.data.obj_ea, 'g_total'), true);
        assert.match(await ida.decompileProcedure(addAddr), /^ {2}g_total \+= /m);
    });

    test('sets the types of variables and symbols', async () => {
        let code = await ida.decompileProcedure(addAddr);
        const sum = await token(addAddr, code, /^ {2}(sum) = /);
        assert.strictEqual(await ida.setLvarType(addAddr, sum.data.lvar, 'unsigned int'), true);
        assert.strictEqual(await ida.setLvarType(addAddr, sum.data.lvar, 'not a type'), false);
        code = await ida.decompileProcedure(addAddr);
        assert.match(code, /^ {2}unsigned int sum; /m);

        const total = await token(addAddr, code, /^ {2}(g_total) \+= /);
        assert.strictEqual(total.data.type, 'int');
        assert.strictEqual(await ida.setSymbolType(total.data.obj_ea, 'unsigned int'), true);
        code = await ida.decompileProcedure(addAddr);
        assert.strictEqual((await token(addAddr, code, /^ {2}(g_total) \+= /)).data.type, 'unsigned int');
    });

    test('saves the database', async () => {
        const saved = path.join(workDir, 'saved.i64');
        await ida.save(saved);
        assert.strictEqual(fs.readFileSync(saved).subarray(0, 4).toString(), 'IDA2');
        assert.strictEqual(ida.filepath, saved);
    });

    test('shuts down', async () => {
        await shutDown(session, false);
    });

    test('reopens the saved database with its changes', async () => {
        const reopened = await openInIDA(path.join(workDir, 'saved.i64'), false);
        const code = await reopened.ida.decompileProcedure(addAddr);
        assert.match(code, /^ {2}unsigned int sum; /m);
        assert.match(code, /^ {2}g_total \+= /m);
        assert.match(code, /^ {2}return sum; +\/\/ kept$/m);
        assert.match(await reopened.ida.decompileProcedure(mainAddr), /^ {2}print_report\($/m);

        await shutDown(reopened, true);
    }, 300_000);
});
