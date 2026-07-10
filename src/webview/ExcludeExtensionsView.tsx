//
//  ExcludeExtensionsView.tsx
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import { useMemo, useState } from 'react';
import { VSCodeButton, VSCodeCheckbox } from '@vscode/webview-ui-toolkit/react';
import { ExtensionEntryDTO } from '../panels/exclude-message-types';

interface Props {
    folderName: string;
    extensions: ExtensionEntryDTO[];
    applied: boolean;
    onApply: (patterns: string[]) => void;
    onCancel: () => void;
}

export function ExcludeExtensionsView({ folderName, extensions, applied, onApply, onCancel }: Props) {
    const [selected, setSelected] = useState<Set<string>>(new Set());

    function toggle(ext: string, checked: boolean) {
        setSelected(prev => {
            const next = new Set(prev);
            if (checked) next.add(ext); else next.delete(ext);
            return next;
        });
    }

    const patterns = useMemo(() => Array.from(selected).map(ext => `**/*.${ext}`), [selected]);

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
                <div style={{ fontSize: 13, fontWeight: 600 }}>Folder extensions in {folderName}</div>
                <div style={{ fontSize: 11, opacity: 0.7, marginTop: 4 }}>
                    Select extensions to exclude everywhere via <code>**/*.ext</code> globs.
                </div>
            </div>

            {extensions.length === 0 ? (
                <div style={{ opacity: 0.6, fontSize: 12 }}>No folder extensions found.</div>
            ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr auto auto', gap: '8px 12px', alignItems: 'center', fontSize: 11, opacity: 0.6, paddingBottom: 4, borderBottom: '1px solid var(--vscode-panel-border)' }}>
                        <span></span>
                        <span>Extension</span>
                        <span style={{ textAlign: 'right' }}>Files</span>
                        <span style={{ textAlign: 'right' }}>Folders</span>
                    </div>
                    {extensions.map(e => (
                        <ExtensionRow
                            key={e.extension}
                            entry={e}
                            checked={selected.has(e.extension)}
                            onToggle={checked => toggle(e.extension, checked)}
                        />
                    ))}
                </div>
            )}

            <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                <VSCodeButton
                    onClick={() => onApply(patterns)}
                    disabled={selected.size === 0 || applied}
                >
                    {applied ? 'Applied' : `Add ${selected.size} to files.exclude`}
                </VSCodeButton>
                <VSCodeButton appearance="secondary" onClick={onCancel}>
                    Close
                </VSCodeButton>
            </div>
        </div>
    );
}

function ExtensionRow({ entry, checked, onToggle }: { entry: ExtensionEntryDTO; checked: boolean; onToggle: (checked: boolean) => void }) {
    return (
        <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr auto auto', gap: '8px 12px', alignItems: 'center', padding: '4px 0' }}>
            <VSCodeCheckbox checked={checked} onChange={(e: any) => onToggle(e.target.checked)} />
            <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                <code style={{ fontFamily: 'var(--vscode-editor-font-family)' }}>**/*.{entry.extension}</code>
                {entry.examples.length > 0 && (
                    <div style={{ fontSize: 11, opacity: 0.6, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        e.g. {entry.examples.slice(0, 3).join(', ')}{entry.examples.length > 3 ? '…' : ''}
                    </div>
                )}
            </div>
            <div style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>{entry.fileCount.toLocaleString()}</div>
            <div style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums', opacity: 0.7 }}>{entry.folderCount}</div>
        </div>
    );
}
