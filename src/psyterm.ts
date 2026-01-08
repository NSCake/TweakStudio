//
//  psyterm.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2023-10-09
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import { ChildProcess } from 'child_process';
import { Event, EventEmitter, Pseudoterminal, TerminalDimensions } from 'vscode';

/**
 * A generic Pseudo-Terminal that allows you to control the output,
 * forwards all output from the associated process to itself,
 * and kills the associated process when the terminal is closed
 */
export default class Psyterm implements Pseudoterminal {
    constructor(
        private readonly process: ChildProcess
    ) {
        // Forward all output from the process to our terminal
        process.stdout?.on('data', data => this.write(data.toString()));
    }

    private writeEmitter = new EventEmitter<string>();
    onDidWrite: Event<string> = this.writeEmitter.event;

    open(initialDimensions: TerminalDimensions | undefined): void { }

    close(): void {
        this.process.kill('SIGHUP');
    }

    /** Write data to the terminal's output */
    write(data: string): void {
        this.writeEmitter.fire(data);
    }
}
