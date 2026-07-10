//
//  webview-utils.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';

export function buildWebviewHtml(
    panel: vscode.WebviewPanel,
    extensionUri: vscode.Uri,
    title: string,
    extraStyle: string = '',
): string {
    const webview = panel.webview;
    const scriptUri = webview.asWebviewUri(vscode.Uri.joinPath(extensionUri, 'dist', 'webview.js'));
    const nonce = makeNonce();
    const csp = webview.cspSource;

    return /* html */`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src ${csp} 'unsafe-inline'; font-src ${csp}; img-src ${csp} data:; connect-src ${csp};">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${title}</title>
    <style>
        body { padding: 16px; }
        ${extraStyle}
    </style>
</head>
<body>
    <div id="root"></div>
    <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
}

function makeNonce(): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    return Array.from({ length: 32 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
}
