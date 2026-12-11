# TweakStudio

## Features

Binary analysis for iOS and macOS apps in IDA Pro and Hopper, from VS Code.

### Unpacked apps

On `.app` bundles and unpacked APKs (`.unpacked` folders) in the Explorer:

- **Generate .strings Files** runs `strings` over every Mach-O binary (or every native library and DEX file of an APK) and opens Search scoped to the results.
- **Analyze Mach-O Dependencies** (also on `.framework` bundles) graphs which binaries in the bundle load which, as Mermaid, DOT or PNG (`tweakstudio.machoDeps.*` settings).
- **Open Main Binary in IDA Pro** and **Open Main Binary in Hopper** (on `.app` bundles) open the executable named by the app's Info.plist.

Their commands also take an unpacked app's `path` (or a `uri`) as a named argument, so other extensions can offer them on their own views.

## Requirements

TODO

## Extension Settings

Include if your extension adds any VS Code settings through the `contributes.configuration` extension point.

For example:

This extension contributes the following settings:

* `myExtension.enable`: enable/disable this extension
* `myExtension.thing`: set to `blah` to do something

## Known Issues

None

## Development

Commands are declared in [`commands.jsonc`](commands.jsonc), not in `package.json`, and handled by methods decorated with `@cmd('<command>')` in [`src/commands/`](src/commands). Both come from [vscode-command-kit](https://github.com/NSCake/vscode-command-kit); its schema (`node_modules/vscode-command-kit/schema/commands.schema.json`) documents every key in `commands.jsonc`.

- `npm run compile` (or `watch`) syncs `commands.jsonc` to `package.json` and regenerates [`src/generated/commands.d.ts`](src/generated/commands.d.ts), which makes undeclared `@cmd` IDs a type error. `npx command-kit sync` does the same without building.
- `npm run lint` fails if `package.json` is out of date with `commands.jsonc`.
- `npm run lint` also lints the IDA and Hopper scripts with [ruff](https://docs.astral.sh/ruff/), configured in [`ruff.toml`](ruff.toml). It runs a pinned version through `uvx`, so it needs [uv](https://docs.astral.sh/uv/). `npm run lint:fix` fixes what it can.
- The IDA scripts in [`ida/`](ida) run in IDA's Python 3, and only use IDAPython, not other packages.
- When running from the debugger, declared commands without a handler are logged to the Tweak Studio output channel.
- The commands for unpacked apps take their target from [`targetPath()`](src/commands/lib/targets.ts): the Explorer's `Uri`, a tree row with a `path`, or a named `uri`, `path` or `node` argument, like `executeCommand('tweakstudio.app.generateStrings', { path })`.

### Testing

- `npm test` runs the unit tests.
- `npm run test:ida` tests [`ida/proxy.py`](ida/proxy.py) in IDA Pro. It compiles a small Objective-C program from [`test/ida/fixture.m`](test/ida/fixture.m), opens it in the text-mode `idat64` without a UI, like the extension opens files in IDA, and calls the proxy's endpoints through the extension's API client. It then reopens the database it saved, to check that the changes it made are kept.
  - It needs IDA Pro on a Mac, and clang from Xcode or its Command Line Tools. It looks for IDA at `/Applications/IDA Pro/ida64.app`; set `IDA_PATH` to use another `ida64.app`. Without them, its tests are skipped.
  - It works in a `test/ida/.work-*` folder, which it deletes afterwards, and stops IDA when it's done.
