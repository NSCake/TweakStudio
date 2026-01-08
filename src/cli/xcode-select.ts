//
//  Created by Tanner Bennett on 26/08/24.
//  Copyright © 2024 Tanner Bennett. All rights reserved.
//

import { VersionedXcodeAppPath, VersionedXcodeBasename, XcodeAppPath, XcodeUtils, XcodeVersion } from '../commands/lib/xcode-utils';
import { BinaryCommand } from './binary-cmd';
import { exec } from 'child_process';
import * as fs from 'fs';

type XcodeApp = {
    path: XcodeAppPath;
    version: XcodeVersion;
}

class XcodeSelect extends BinaryCommand {
    protected commandName = 'xcode-select';
    protected expectedBinaryPath = { absolute: '/usr/bin/xcode-select' };

    static shared = new XcodeSelect();

    async getSelectedVersion(): Promise<string> {
        return await this.runCommand('-p');
    }

    async getSelectedApp(): Promise<XcodeApp | undefined> {
        const active = await this.getSelectedVersion();
        if (active.length === 0) { return undefined; }

        const installed = await this.listInstalledVersions();
        return installed.find(x => active.startsWith(x.path));
    }

    async setSelectedVersion(path: XcodeAppPath): Promise<void> {
        // Use osascript to request admin privileges
        return new Promise((resolve, reject) => {
            const script = `do shell script "xcode-select -s '${path}'" with administrator privileges`;
            exec(`osascript -e '${script}'`, (error, stdout, stderr) => {
                if (error) {
                    reject(error);
                } else {
                    resolve();
                }
            });
        });
    }

    async resetSelectedVersion() {
        await this.runCommand('-r');
    }

    async listInstalledVersions(): Promise<XcodeApp[]> {
        const folders = await fs.promises.readdir('/Applications');
        // Map contents of /Applications to Xcode app paths
        const xcodePaths: VersionedXcodeAppPath[] = folders
            .filter(f => f.match(/Xcode(-.+)\.app/))
            .map(f => {
                const path: VersionedXcodeAppPath = `/Applications/${f as VersionedXcodeBasename}`;
                return path;
            });

        // Get the version info of each app from its version.plist
        const versions = await Promise.all(xcodePaths.map(p => XcodeUtils.readXcodeVersion(p)));
        const xcodes: XcodeApp[] = xcodePaths.map((path, i) => ({ path, version: versions[i] }));

        return xcodes;
    }
}

export default XcodeSelect.shared;
