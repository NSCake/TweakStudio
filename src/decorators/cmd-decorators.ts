//
//  cmd-decorators.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2024-04-11
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window, Uri } from 'vscode';
import { Commands } from '../commands/commands-base';
import { Statusbar } from '../status';
import { utils } from 'mocha';
import { Util } from '../util';

function isPromise(thing: any): thing is Promise<any> {
    return !!thing.then;
}

/** Arguments passed to command functions */
export type CmdArgs<T = any[]> = T & {
    /** Arguments supplied by VS Code (e.g., file URIs from context menu actions) */
    supplied: T;
    /** Cancellation token for cancellable commands */
    token?: vscode.CancellationToken;
    /** The first Uri argument supplied by VS Code, if any */
    uri?: Uri;
};

/** A schema for commands as they are written in `commands.jsonc`, including our own additions */
export type PackageJSONCommandEntry = {
    command: string,
    title: string,
    icon?: string,
    enablement?: string,

    /** A label to display in a progress view for the command */
    progress?: string,
    /** Whether the command is cancellable--if so, it should accept an additional cancellation token arg */
    cancellable?: boolean,
    /** A label to display in the status area for the command */
    status?: string,
    /** Whether the command operates on TreeItems and expects 1+ items */
    isMultiSelect?: boolean,
};

export type CommandRegistration = {
    name: string,
    type: new (...args: any[]) => any,
    methodName: string,
    method: (...args: any[]) => any,
    finalInvocation: (...args: any[]) => any,
};

/** A decorator to use on `Commands` subclass methods to register extension commands */
export function cmd(name: string) {
    const options = Commands.contributedCommands.find(c => c.command === name);

    return function<C extends Commands>(type: C, propertyKey: string, descriptor: PropertyDescriptor) {
        // descriptor.value is the method we are decorating
        const multiSelect = options?.isMultiSelect ?? false;

        /** Build CmdArgs from supplied arguments */
        function buildCmdArgs(supplied: any[], token?: vscode.CancellationToken): CmdArgs {
            // Find first Uri in supplied args
            const uri = supplied.find(arg => arg instanceof Uri);
            
            const namedArgs = { supplied, uri, token };
            const suppliedIsObject = supplied.length === 1 && Util.isObject(supplied[0]);

            // CmdArgs is a merge of named args and supplied args
            return Object.assign(
                supplied,
                // Allow passing an object for named args
                // when invoking commands programmatically
                suppliedIsObject ? { ...namedArgs, ...supplied[0] } : namedArgs
            ) as CmdArgs;
        }

        /** Necessary to allow sending multiple selections to a command */
        function processMultiSelect(args: any[], isMultiSelect: boolean): any[] {
            if (isMultiSelect) {
                if (args[1] && Array.isArray(args[1])) {
                    // This will be an array of selections——we wrap it in an array
                    // so we can use the spread operator to pass it to the command
                    // as an array of selections as the argument
                    return [args[1]];
                }
                else {
                    // This will be a single selection, so we need to wrap it in
                    // an array to make it a list of selections, and then wrap
                    // it it in another array so we can use the spread operator
                    return [[args[0]]];
                }
            }
            else {
                return args;
            }
        }

        const invocation = async (cmdArgs: CmdArgs): Promise<any> => {
            await descriptor.value.call(type, cmdArgs);
        };

        /** Invoke a command with a given status bar title */
        async function invokeWithStatus(impl: typeof invocation, cmdArgs: CmdArgs, status: string) {
            // Begin showing status
            Statusbar.push(status);

            // Create callback to hide status
            const hide = () => {
                Statusbar.pop(status);
            };

            // Invoke method; give method responsibility to hide status
            const maybePromise = impl(cmdArgs);

            // Hide status ourselves if it is not a promise
            if (!isPromise(maybePromise)) {
                hide();
                await maybePromise;
            }

            // Return result
            return maybePromise;
        }

        /** Invoke a command with a given progress indicator message */
        async function invokeWithProgress(impl: typeof invocation, args: CmdArgs, progress: string) {
            // Begin showing progress
            return await window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: progress,
                cancellable: options?.cancellable ?? false,
            }, async (progress, token) => {
                return await impl({ ...args, token });
            });
        }

        const finalInvocation = async (...args: any[]) => {
            // Pull out multi selections if necessary
            const processedArgs = processMultiSelect(args, multiSelect);
            const cmdArgs = buildCmdArgs(processedArgs);

            try {
                if (options?.status) {
                    return await invokeWithStatus(invocation, cmdArgs, options.status);
                } else if (options?.progress) {
                    return await invokeWithProgress(invocation, cmdArgs, options.progress);
                } else {
                    return await invocation(cmdArgs);
                }
            } catch (error: any) {
                if (error && error.message) {
                    if (error.message.length > 500) {
                        type.outputChannel.appendLine(`Error running command ${name}:`);
                        type.outputChannel.append(error.message);
                        type.outputChannel.appendLine('\n\n');
                        type.outputChannel.show();
                        window.showErrorMessage(
                            `An error occurred running command ${name}, see Output for details`
                        );
                    } else {
                        window.showErrorMessage(error.message);
                    }
                }
            }
        };

        const commandMetadata = Commands.contributedCommands.find(c => c.command === name);

        /** Add the command to the registry; Commands.init() will register them */
        Commands.commandMap[name] = {
            name,
            type: type as any,
            methodName: propertyKey,
            method: descriptor.value,
            finalInvocation,
        };
    };
}

export type StatusBarDecl = Pick<vscode.StatusBarItem, 'text' | 'tooltip' | 'command'>;

/**
 * A decorator to use on `Commands` subclass properties to register status bar items.
 * Will populate the property with a `vscode.StatusBarItem` instance.
 * Property must be static.
 */
export function status(decl: StatusBarDecl) {
    return function<C extends typeof Commands>(type: C, propertyKey: keyof C) {
        // Create and populate status bar item
        const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
        for (const k in decl) {
            const key = k as keyof StatusBarDecl;
            statusBarItem[key] = decl[key] as any;
        }

        // Store the status bar item on the type
        type[propertyKey] = statusBarItem as any;

        // Add to registry
        Commands.statusBarItems.push(statusBarItem);
    };
}
