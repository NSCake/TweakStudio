# TweakStudio

## Features

Binary analysis for iOS and macOS apps in IDA Pro and Hopper, from VS Code.

### Unpacked apps

On `.app` bundles and unpacked APKs (`.unpacked` folders) in the Explorer:

- **Generate .strings Files** runs `strings` over every Mach-O binary (or every native library and DEX file of an APK) and opens Search scoped to the results.
- **Analyze Mach-O Dependencies** (also on `.framework` bundles) graphs which binaries in the bundle load which, as Mermaid, DOT or PNG (`tweakstudio.machoDeps.*` settings).

Getting apps, and unpacking, packing and inspecting IPAs and APKs, is the Cr4ckstore extension's (`nscake.cr4ckstore`) job: its App Library replaces the one Tweak Studio had, along with the `tweakstudio.ipa.*` settings and the App Library agent tools. When Cr4ckstore is installed, apps in its App Library also get Tweak Studio's actions:

- **Open Main Binary in IDA Pro** and **Open Main Binary in Hopper**, on unpacked iOS apps and their main binary
- **Generate .strings Files**, on unpacked iOS and Android apps
- **Analyze Mach-O Dependencies**, on unpacked iOS apps and their frameworks

Tweak Studio doesn't need Cr4ckstore; without it, these are only in the Explorer (Open Main Binary isn't, since **Open in IDA Pro** and **Open in Hopper** open any file).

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
- The commands for unpacked apps add `view/item/context` menus to Cr4ckstore's `cr4ckstore.apps` view, keyed on its rows' context values (`libraryApp`, `libraryUnpackedApk`, `libraryBinary`, `libraryFramework`; see `src/api.ts` in Cr4ckstore). Those menus pass the row, a `LibraryItem` with the `path` it stands for, so the handlers take the target from [`targetPath()`](src/commands/lib/targets.ts): the Explorer's `Uri`, a library row, or a named `uri`, `path` or `node` argument, like `executeCommand('tweakstudio.app.generateStrings', { path })`. Cr4ckstore is optional, so there's no `extensionDependencies`; without it the menus never show.

### Testing

- `npm test` runs the unit tests.
- `npm run test:ida` tests [`ida/proxy.py`](ida/proxy.py) in IDA Pro. It compiles a small Objective-C program from [`test/ida/fixture.m`](test/ida/fixture.m), opens it in the text-mode `idat64` without a UI, like the extension opens files in IDA, and calls the proxy's endpoints through the extension's API client. It then reopens the database it saved, to check that the changes it made are kept.
  - It needs IDA Pro on a Mac, and clang from Xcode or its Command Line Tools. It looks for IDA at `/Applications/IDA Pro/ida64.app`; set `IDA_PATH` to use another `ida64.app`. Without them, its tests are skipped.
  - It works in a `test/ida/.work-*` folder, which it deletes afterwards, and stops IDA when it's done.
