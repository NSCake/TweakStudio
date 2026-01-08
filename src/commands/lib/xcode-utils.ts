//
//  Created by Tanner Bennett on 04/10/24.
//  Copyright © 2024 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import path from 'path';
import { exec } from 'child_process';
import { Util } from '../../util';
import TweakStudioWorkspace from '../../workspace';

class PlutilCmd {
    protected commandName = 'plutil';
    protected binaryPath = '/usr/bin/plutil';

    async convert(plistPath: string, outputPath: string, format: 'json' | 'xml'): Promise<void> {
        const args = [
            '-convert', format,
            `'${plistPath}'`,
            '-o', `'${outputPath}'`,
        ];

        return new Promise((resolve, reject) => {
            exec(`${this.binaryPath} ${args.join(' ')}`, (error, stdout, stderr) => {
                if (error) {
                    reject(error);
                } else {
                    resolve();
                }
            });
        });
    }
}

export type VersionedXcodeBasename = `Xcode-${string}.app`;
export type VersionedXcodeAppPath = `/Applications/${VersionedXcodeBasename}`;
export type DefaultXcodeAppPath = `/Applications/Xcode.app`;
export type XcodeAppPath = DefaultXcodeAppPath | VersionedXcodeAppPath;

export type XcodeVersion = {
    version: string;
    build: string;
};

export function xcodeVersionsEqual(a: XcodeVersion, b: XcodeVersion) {
    return a.version === b.version && a.build === b.build;
}

export class XcodeUtils {
    private static plutil = new PlutilCmd();
    private static versionCache: { [key: string]: XcodeVersion } = {};

    private static async readPlistAsJSON(plistPath: string): Promise<any> {
        // Pull out filename of plist
        const filename = path.basename(plistPath);
        // Save JSON in temp folder
        const jsonPath = Util.tempFile(`${filename}.json`);

        // Invoke plutil
        await this.plutil.convert(plistPath, jsonPath, 'json');

        // Read and return JSON file
        const uri = vscode.Uri.file(jsonPath);
        const jsonData = await vscode.workspace.fs.readFile(uri);
        return JSON.parse(jsonData.toString());
    }

    static async readXcodeVersion(xcodeAppPath: string): Promise<XcodeVersion> {
        // Trim anything after .app
        if (xcodeAppPath.includes('.app/')) {
            xcodeAppPath = xcodeAppPath.split('.app/')[0] + '.app';
        }

        // Check cache first
        if (this.versionCache[xcodeAppPath]) {
            return this.versionCache[xcodeAppPath];
        }

        const versionPath = path.join(xcodeAppPath, 'Contents', 'version.plist');
        const versionJSON = await this.readPlistAsJSON(versionPath);
        const build = versionJSON['ProductBuildVersion'];
        let version = versionJSON['CFBundleShortVersionString'];

        if (version && build) {
            // Append a final digit to the version number if it is missing
            if (version.split('.').length === 2) {
                version += '.0';
            }

            const result = { version, build };
            this.versionCache[xcodeAppPath] = result;
            return result;
        }

        throw new Error(`Could not read Xcode version from ${versionPath}`);
    }

}
