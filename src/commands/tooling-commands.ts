//
//  Created by Tanner Bennett on 23/10/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import { window } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { cmd, CmdArgs } from '../decorators/cmd-decorators';
import { Commands } from './commands-base';

type PlistFormat = 'xml1' | 'binary1' | 'json';

export class ToolingCommands extends Commands {

    @cmd('tweakstudio.convertPlist')
    async convertPlist(args: CmdArgs<{ format: PlistFormat }>) {
        // Handle both Uri from context menu and string path from programmatic call
        const plistPath = args.uri?.fsPath;
        if (!plistPath) { return; }

        const currentFormat = await this.detectPlistFormat(plistPath);
        if (!currentFormat) {
            window.showErrorMessage('Unable to detect plist format');
            return;
        }

        const targetFormat = args.format || await this.promptForPlistFormat(currentFormat);
        if (!targetFormat) return;

        try {
            await this.convertPlistFormat(plistPath, targetFormat);
            const filename = path.basename(plistPath);
            window.showInformationMessage(`Successfully converted ${filename} to ${targetFormat} format`);
        } catch (error: any) {
            window.showErrorMessage(`Failed to convert plist: ${error.message}`);
        }
    }

    private async detectPlistFormat(plistPath: string): Promise<PlistFormat | undefined> {
        try {
            const buffer = fs.readFileSync(plistPath);

            // Check for binary plist
            if (buffer.slice(0, 6).toString('ascii') === 'bplist') {
                return 'binary1';
            }

            // Check for XML plist
            const content = buffer.toString('utf8').trim();
            if (content.startsWith('<?xml') || content.startsWith('<plist')) {
                return 'xml1';
            }

            // Check for JSON
            if (content.startsWith('{') || content.startsWith('[')) {
                try {
                    JSON.parse(content);
                    return 'json';
                } catch {
                    // Not valid JSON
                }
            }

            return undefined;
        } catch {
            return undefined;
        }
    }

    private async promptForPlistFormat(currentFormat: PlistFormat): Promise<PlistFormat | undefined> {
        const allFormats: PlistFormat[] = ['xml1', 'binary1', 'json'];
        const availableFormats = allFormats.filter(f => f !== currentFormat);

        const formatLabels: Record<PlistFormat, string> = {
            'json': 'JSON',
            'xml1': 'XML',
            'binary1': 'Binary',
        };

        const items = availableFormats.map(format => ({
            label: formatLabels[format],
            format
        }));

        const selected = await window.showQuickPick(items, {
            placeHolder: 'Select target format',
            title: 'Convert Plist Format'
        });

        return selected?.format;
    }

    private async convertPlistFormat(plistPath: string, targetFormat: PlistFormat): Promise<void> {
        return new Promise((resolve, reject) => {
            const { spawn } = require('child_process');
            const proc = spawn('plutil', ['-convert', targetFormat, '-r', plistPath]);

            let stderr = '';

            proc.stderr.on('data', (data: Buffer) => {
                stderr += data.toString();
            });

            proc.on('close', (code: number) => {
                if (code === 0) {
                    resolve();
                } else {
                    reject(new Error(stderr || `plutil failed with exit code ${code}`));
                }
            });

            proc.on('error', (err: Error) => {
                reject(err);
            });
        });
    }
}
