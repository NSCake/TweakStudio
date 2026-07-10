//
//  form-panel.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-27
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Commands } from '../commands/commands-base';
import { Form } from './form-common';
import { ExtToWebviewMessage, FieldValidationError, WebviewToExtMessage } from './form-types';

/** Manages webview panel instances for Form subclasses. One panel per form class at a time. */
export class FormPanel {
    private static panels = new Map<string, FormPanel>();

    private readonly panel: vscode.WebviewPanel;
    private readonly form: Form;
    private readonly initialValues?: Record<string, string>;

    private constructor(form: Form, initialValues?: Record<string, string>) {
        this.form = form;
        this.initialValues = initialValues;
        const context = Commands.context;

        this.panel = vscode.window.createWebviewPanel(
            `tweakstudio.form.${form.constructor.name}`,
            form.title,
            vscode.ViewColumn.One,
            {
                enableScripts: true,
                retainContextWhenHidden: true,
                localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, 'dist')],
            }
        );

        this.panel.webview.html = this.buildHtml();
        this.panel.onDidDispose(() => {
            FormPanel.panels.delete(form.constructor.name);
        });

        this.panel.webview.onDidReceiveMessage(async (message: WebviewToExtMessage) => {
            if (message.type === 'ready') {
                // Webview signals it is loaded and listening — safe to send initial data now
                this.send({
                    type: 'init',
                    form: { title: form.title, fields: form.fields, submitLabel: form.submitLabel },
                    initialValues: this.initialValues,
                });
            } else if (message.type === 'submit') {
                this.send({ type: 'running' });
                try {
                    await form.onSubmit(message.values);
                    if (form.keepOpenAfterSubmit) {
                        this.send({ type: 'submitted' });
                    } else {
                        this.panel.dispose();
                    }
                } catch (e: any) {
                    if (e instanceof FieldValidationError) {
                        const fieldKeys = new Set(form.fields.map(f => f.key));
                        const matched: Record<string, string> = {};
                        const unmatched: string[] = [];
                        for (const [key, msg] of Object.entries(e.fieldErrors)) {
                            if (fieldKeys.has(key)) {
                                matched[key] = msg;
                            } else {
                                unmatched.push(`[${key}] ${msg}`);
                            }
                        }
                        if (Object.keys(matched).length > 0) {
                            this.send({ type: 'field-errors', errors: matched });
                        }
                        if (unmatched.length > 0) {
                            this.send({ type: 'error', message: unmatched.join('\n') });
                        }
                    } else {
                        this.send({ type: 'error', message: e.message ?? String(e) });
                    }
                }
            } else if (message.type === 'cancel') {
                this.panel.dispose();
            }
        });
    }

    static show(form: Form, initialValues?: Record<string, string>): void {
        const key = form.constructor.name;
        const existing = FormPanel.panels.get(key);
        if (existing) {
            existing.panel.reveal();
            return;
        }
        const instance = new FormPanel(form, initialValues);
        FormPanel.panels.set(key, instance);
    }

    private send(message: ExtToWebviewMessage): void {
        this.panel.webview.postMessage(message);
    }

    private buildHtml(): string {
        const context = Commands.context;
        const webview = this.panel.webview;
        const scriptUri = webview.asWebviewUri(
            vscode.Uri.joinPath(context.extensionUri, 'dist', 'webview.js')
        );
        const nonce = getNonce();
        const csp = webview.cspSource;

        return /* html */`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src ${csp} 'unsafe-inline'; font-src ${csp}; img-src ${csp} data:; connect-src ${csp};">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${this.form.title}</title>
    <style>
        body { padding: 16px; overflow: hidden; }
        .form-row { margin-bottom: 12px; display: flex; flex-direction: column; gap: 4px; }
        .field-wrapper { margin-top: 4px; }
        .field-hint { font-size: 11px; opacity: 0.7; margin-top: 2px; }
        .actions { margin-top: 20px; display: flex; gap: 8px; }
        vscode-text-field, vscode-text-area, vscode-dropdown { width: 100%; }
        vscode-text-area.flex-textarea { flex: 1; min-height: 0; }
        vscode-text-area.flex-textarea::part(control) { height: 100%; resize: none; }
    </style>
</head>
<body>
    <div id="root"></div>
    <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
    }
}

function getNonce(): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    return Array.from({ length: 32 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
}
