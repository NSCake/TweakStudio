//
//  commands-base.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2022-09-14
//

import { CancellationToken, commands, ExtensionContext, Progress, window } from 'vscode';
import * as vscode from 'vscode';
import { PackageJSONCommandEntry } from '../decorators/cmd-decorators';

/**
 * Base class for all commands in the extension.
 *
 * To add commands to the extension:
 * 1. Subclass this class
 * 2. Add methods annotated with `@cmd`
 * 3. Add the class name to `kCommandTypes` in `extension.ts`
 *
 * Commands defined in the base class are callable by subclasses.
 */
export class Commands {
    /**
     * `Commands` subclasses are added here
     * so that the extension can instantiate them all as the extension activates.
     */
    static commandsRegistry: Commands[] = [];
    /** The output channel for this extension. See `cmd-decorators.ts`. */
    static outputChannel: vscode.OutputChannel = window.createOutputChannel('TweakStudio');
    /** A map of command IDs to their invocations, populated by `cmd-decorators.ts`. */
    static commandMap: { [command: string]: any } = {};
    /** `contributes.commands` pulled from the extension's package.json */
    static contributedCommands: PackageJSONCommandEntry[] =
        vscode.extensions.getExtension('NSCake.tweak-studio')?.packageJSON.contributes.commands ?? [];

    /**
     * Subclasses can add status bar items here to be displayed at all times.
     * Use @status() to create one conveniently and store it in a static property.
     */
    static statusBarItems: vscode.StatusBarItem[] = [];

    /** Set during activation; used by FormPanel and other features needing the extension context. */
    static context: ExtensionContext;

    /** Errors and other output are written to this extension's output channel */
    public get outputChannel() {
        return Commands.outputChannel;
    }

    /** Called in extension.ts to register all commands; do not use */
    public static init(context: ExtensionContext) {
        Commands.context = context;
        for (const [cmd, reg] of Object.entries(this.commandMap)) {
            context.subscriptions.push(commands.registerCommand(cmd, reg.finalInvocation));
        }
    }

    /** Run a closure with a progress notification */
    protected withProgress<T>(
        label: string,
        callback: (
            progress: Progress<{ message?: string; increment?: number }>,
            token: CancellationToken
        ) => Promise<T>,
        cancellable?: boolean,
    ): Thenable<T> {
        return window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: label,
            cancellable,
        }, callback);
    }
}
