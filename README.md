# TweakStudio

## Features

TODO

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
