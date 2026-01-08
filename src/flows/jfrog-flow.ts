//
//  jfrog-flow.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2024-04-14
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import { BinaryCommand } from '../cli/binary-cmd';
import { Flow, FlowStep } from './flow-common';

export class JFrogFlow extends Flow {

    title = 'JFrog Artifactory Setup';

    private username: string | undefined;
    private apiKey: string | undefined;
    private security = new SecurityCmd();

    steps: FlowStep[] = [
        async () => {
            const didHitNext = await window.showInformationMessage(this.title, {
                modal: true,
                detail: [
                    'This flow will walk you through setting up JFrog Artifactory. ',
                    'You will enter your email as your username, create an API key ',
                    'in the JFrog dashboard, and enter it here.\n\n',
                    'If you previously set up JFrog, your saved credentials will be displayed ',
                    'in the input fields where you can view or edit them.'
                ].join('')
            }, 'Next');
            this.abortUnless(didHitNext);
        },
        async () => {
            this.username = await window.showInputBox({
                prompt: 'Enter JFrog Username',
                placeHolder: 'you@example.com',
                value: await this.security.findGenericPassword('ARTIFACTORY_USER'),
                validateInput: (input) => {
                    if (!input.includes('@')) {
                        return 'Invalid email';
                    }
                    return null;
                }
            });

            this.abortUnless(this.username);
        },
        async () => {
            const didHitNext = await window.showInformationMessage(this.title, {
                modal: true,
                detail: 'Clicking next will take you to the JFrog dashboard. You will log in with SSO.',
            }, 'Next');
            this.abortUnless(didHitNext);
        },
        async () => {
            await vscode.env.openExternal(Uri.parse('https://jfrog.io/ui/user_profile'));
        },
        async () => {
            const choice = await window.showInformationMessage(this.title, {
                modal: true,
                detail: [
                    "If you're not on the JFrog user profile page, click ",
                    '"Go to Dashboard" below. Otherwise, click "Next".',
                ].join('')
            }, 'Next', 'Go to Dashboard');

            if (choice === 'Go to Dashboard') {
                await this.runStep(this.currentStep-1);
            } else {
                this.abortUnless(choice === 'Next');
            }
        },
        async () => {
            const didHitNext = await window.showInformationMessage(this.title, {
                modal: true,
                detail: [
                    '1. Click Generate API Key, then Copy to clipboard.',
                    '2. Click Save in the bottom right corner.',
                    '3. Click the button below and paste the API key in the input field.',
                ].join('\n')
            }, 'I have my API key copied');
            this.abortUnless(didHitNext);
        },
        async () => {
            this.apiKey = await window.showInputBox({
                prompt: 'Enter JFrog API key',
                placeHolder: 'API key goes here',
                value: await this.security.findGenericPassword('ARTIFACTORY_PASSWORD')
            });
            this.abortUnless(this.apiKey);
        },
        async () => {
            if (!this.username || !this.apiKey) {
                this.abort();
                return;
            }

            // Show progress notification while saving
            await window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: 'Saving JFrog credentials...',
                cancellable: false,
            }, async () => {
                await this.saveJFrogUsername(this.username!);
                await this.saveJFrogAPIKey(this.apiKey!);

                // Show success modal with username and API key
                await window.showInformationMessage(this.title, {
                    modal: true,
                    detail: [
                        'JFrog credentials saved successfully.',
                        `Username: ${this.username}`,
                        `API Key: ${this.apiKey}`,
                    ].join('\n')
                }, { title: 'Done', isCloseAffordance: true });
            });
        },
    ];

    private async saveJFrogUsername(username: string) {
        this.security.addGenericPassword('ARTIFACTORY_USER', username);
    }

    private async saveJFrogAPIKey(apiKey: string) {
        this.security.addGenericPassword('ARTIFACTORY_PASSWORD', apiKey);
    }
}

class SecurityCmd extends BinaryCommand {
    protected commandName = 'security';
    protected expectedBinaryPath = {
        absolute: '/usr/bin/security',
    };

    private currentUser = process.env.USER;

    async addGenericPassword(service: string, secret: string) {
        if (!this.currentUser) {
            throw new Error(`Error running \`${this.commandName}\`: Could not read $USER`);
        }

        const args = [
            'add-generic-password',
            '-U',
            '-a', this.currentUser,
            '-D', '"environment variable"',
            '-s', `"${service}"`,
            '-w', `"${secret}"`,
        ];

        await this.runCommand(args.join(' '));
    }

    async findGenericPassword(service: string): Promise<string> {
        const cmd = `find-generic-password -s "${service}" -w`;
        return await this.runCommand(cmd);
    }

    async deleteGenericPassword(service: string) {
        const cmd = `delete-generic-password -s "${service}"`;
        await this.runCommand(cmd);
    }
}
