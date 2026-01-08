//
//  Created by Tanner Bennett on 22/07/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { API, GitExtension, RefType, Repository } from './vscode-git';

export class GitHelper {
    private static activatedExtension: GitExtension | undefined;

    private static listenForDidChangeEnablement() {
        this.activatedExtension?.onDidChangeEnablement(this.onDidChangeEnablement);
    }

    private static onDidChangeEnablement(enabled: boolean) {
        if (!enabled) {
            this.activatedExtension = undefined;
        } else {
            this.activate();
        }
    }

    private static async activate(): Promise<GitExtension> {
        if (!this.activatedExtension) {
            const gitExtension = vscode.extensions.getExtension<GitExtension>('vscode.git');
            if (!gitExtension) {
                throw new Error('Git extension not found');
            }

            this.activatedExtension = gitExtension.isActive
                ? gitExtension.exports
                : await gitExtension.activate();

            this.listenForDidChangeEnablement();
        }

        return this.activatedExtension;
    }

    private gitEnvironment: API | undefined;

    /** We assume there is only one repository in the workspace */
    public readonly repository: Repository;

    /** Use this instead of `new` */
    public static async init(): Promise<GitHelper> {
        const git = new GitHelper(await this.activate());
        if (!git.repository) {
            throw new Error('No Git repository found');
        }

        return git;
    }

    /** Use init */
    private constructor(ext: GitExtension) {
        this.gitEnvironment = ext.getAPI(1);
        this.repository = this.gitEnvironment.repositories[0];
    }

    public get branch(): string | undefined {
        return this.repository.state.HEAD?.name;
    }

    public get HEAD(): string | undefined {
        return this.repository.state.HEAD?.commit;
    }

    public async revParse(ref: string): Promise<string | undefined> {
        // Fetch all remote refs
        const refs = await this.repository.getRefs({ contains: ref });

        if (ref === 'HEAD') {
            const headRef = refs.find(r => r.type === RefType.Head);
            return headRef?.commit;
        }

        const namedRef = refs.find(r => r.name === ref);
        return namedRef?.commit;
    }
}
