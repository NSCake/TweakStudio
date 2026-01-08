//
//  Created by Tanner Bennett on 23/03/25.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { workspace } from 'vscode';

type ShowTerminalConfig = {
    other: vscode.TaskRevealKind,
    buildTest: vscode.TaskRevealKind,
};
type ConfigStorage = {
    showTerminal: ShowTerminalConfig,
};

class Config {
    public static readonly shared = new Config();

    private storage: ConfigStorage;

    private constructor() {
        this.storage = this.reloadConfig();
        workspace.onDidChangeConfiguration(() => this.storage = this.reloadConfig());
    }

    private get<T>(section: string, subsection: string): T | undefined;
    private get<T>(section: string, subsection: string, defaultValue: T): T;
    private get<T>(section: string, subsection: string, defaultValue?: T): T | undefined {
        return workspace.getConfiguration(`tweakstudio.${section}`).get(subsection, defaultValue);
    }

    private update<T>(section: string, subsection: string, value: T) {
        workspace.getConfiguration(`tweakstudio.${section}`).update(subsection, value, true);
    }

    private reloadConfig(): ConfigStorage {
        let showTerminal = {
            other: this.get('tasks.showTerminal', 'other', vscode.TaskRevealKind.Silent),
            buildTest: this.get('tasks.showTerminal', 'buildTest', vscode.TaskRevealKind.Always)
        };

        showTerminal = this.observeMutations(showTerminal, 'tasks.showTerminal');

        return { showTerminal };
    }

    private observeMutations<T extends object>(obj: T, section: string): T {
        return new Proxy(obj, {
            set: (target: { [key: string]: any }, property: string | symbol, value: any) => {
                target[property as string] = value;
                this.update(section, property as string, value);
                return true;
            }
        }) as T;
    }

    public get showTerminal(): ShowTerminalConfig {
        return this.storage.showTerminal;
    }
}

export default Config.shared as Config;
