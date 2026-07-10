//
//  index.tsx
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-27
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { provideVSCodeDesignSystem, allComponents } from '@vscode/webview-ui-toolkit';
import { FormRenderer } from './FormRenderer';
import { ExcludeTreeView } from './ExcludeTreeView';
import { ExcludeExtensionsView } from './ExcludeExtensionsView';
import { FormDef, ExtToWebviewMessage, WebviewToExtMessage } from '../forms/form-types';
import {
    ExcludeTreeExtToWebview,
    ExcludeExtensionsExtToWebview,
    ExcludeWebviewToExt,
    FolderNodeDTO,
    ExtensionEntryDTO,
} from '../panels/exclude-message-types';

provideVSCodeDesignSystem().register(allComponents);

type AnyExtMsg = ExtToWebviewMessage | ExcludeTreeExtToWebview | ExcludeExtensionsExtToWebview;
type AnyWebviewMsg = WebviewToExtMessage | ExcludeWebviewToExt;

declare function acquireVsCodeApi(): {
    postMessage(message: AnyWebviewMsg): void;
};
const vscode = acquireVsCodeApi();

type ViewKind = null | 'form' | 'exclude-tree' | 'exclude-extensions';

function App() {
    const [view, setView] = useState<ViewKind>(null);

    // Form-mode state
    const [form, setForm] = useState<FormDef | null>(null);
    const [initialValues, setInitialValues] = useState<Record<string, string> | undefined>(undefined);
    const [isRunning, setIsRunning] = useState(false);
    const [runError, setRunError] = useState<string | null>(null);
    const [pythonErrors, setPythonErrors] = useState<Record<string, string>>({});

    // Exclude-mode state
    const [folderName, setFolderName] = useState<string>('');
    const [tree, setTree] = useState<FolderNodeDTO | null>(null);
    const [extensions, setExtensions] = useState<ExtensionEntryDTO[] | null>(null);
    const [applied, setApplied] = useState(false);

    useEffect(() => {
        const handler = (event: MessageEvent) => {
            const message = event.data as AnyExtMsg;
            if (message.type === 'init') {
                const v = (message as any).view as ViewKind | undefined;
                if (v === 'exclude-tree') {
                    const m = message as Extract<ExcludeTreeExtToWebview, { type: 'init' }>;
                    setView('exclude-tree');
                    setFolderName(m.folderName);
                    setTree(m.tree);
                } else if (v === 'exclude-extensions') {
                    const m = message as Extract<ExcludeExtensionsExtToWebview, { type: 'init' }>;
                    setView('exclude-extensions');
                    setFolderName(m.folderName);
                    setExtensions(m.extensions);
                } else {
                    const m = message as Extract<ExtToWebviewMessage, { type: 'init' }>;
                    setView('form');
                    setForm(m.form);
                    setInitialValues(m.initialValues);
                }
            } else if (message.type === 'running') {
                setIsRunning(true);
                setRunError(null);
                setPythonErrors({});
            } else if (message.type === 'submitted') {
                setIsRunning(false);
                setRunError(null);
                setPythonErrors({});
            } else if (message.type === 'field-errors') {
                setIsRunning(false);
                setPythonErrors(message.errors);
            } else if (message.type === 'error') {
                setIsRunning(false);
                setRunError(message.message);
            } else if (message.type === 'applied') {
                setApplied(true);
            }
        };
        window.addEventListener('message', handler);
        vscode.postMessage({ type: 'ready' });
        return () => window.removeEventListener('message', handler);
    }, []);

    if (view === null) {
        return <div style={{ padding: 16, opacity: 0.5 }}>Loading…</div>;
    }

    if (view === 'form' && form) {
        return (
            <FormRenderer
                form={form}
                initialValues={initialValues}
                isRunning={isRunning}
                runError={runError}
                pythonErrors={pythonErrors}
                onSubmit={values => vscode.postMessage({ type: 'submit', values })}
            />
        );
    }

    if (view === 'exclude-tree' && tree) {
        return (
            <ExcludeTreeView
                folderName={folderName}
                tree={tree}
                applied={applied}
                onApply={(patterns: string[]) => vscode.postMessage({ type: 'apply', patterns })}
                onCancel={() => vscode.postMessage({ type: 'cancel' })}
            />
        );
    }

    if (view === 'exclude-extensions' && extensions) {
        return (
            <ExcludeExtensionsView
                folderName={folderName}
                extensions={extensions}
                applied={applied}
                onApply={(patterns: string[]) => vscode.postMessage({ type: 'apply', patterns })}
                onCancel={() => vscode.postMessage({ type: 'cancel' })}
            />
        );
    }

    return <div style={{ padding: 16, opacity: 0.5 }}>Loading…</div>;
}

const rootEl = document.getElementById('root');
if (rootEl) {
    createRoot(rootEl).render(<App />);
}
