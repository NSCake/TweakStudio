//
//  ExcludeTreeView.tsx
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import { useMemo, useState } from 'react';
import {
    VSCodeButton,
    VSCodeCheckbox,
    VSCodeRadio,
    VSCodeRadioGroup,
} from '@vscode/webview-ui-toolkit/react';
import { FolderNodeDTO } from '../panels/exclude-message-types';

interface Props {
    folderName: string;
    tree: FolderNodeDTO;
    applied: boolean;
    onApply: (patterns: string[]) => void;
    onCancel: () => void;
}

type GlobMode = 'relative' | 'basename';

export function ExcludeTreeView({ folderName, tree, applied, onApply, onCancel }: Props) {
    const [step, setStep] = useState<'select' | 'glob'>('select');
    const [selected, setSelected] = useState<Set<string>>(new Set());
    const [expanded, setExpanded] = useState<Set<string>>(() => new Set(tree.children.map(c => c.relPath)));
    const [globMode, setGlobMode] = useState<Record<string, GlobMode>>({});

    function toggleSelect(relPath: string, checked: boolean) {
        setSelected(prev => {
            const next = new Set(prev);
            if (checked) next.add(relPath); else next.delete(relPath);
            return next;
        });
    }

    function toggleExpand(relPath: string) {
        setExpanded(prev => {
            const next = new Set(prev);
            if (next.has(relPath)) next.delete(relPath); else next.add(relPath);
            return next;
        });
    }

    function setMode(relPath: string, mode: GlobMode) {
        setGlobMode(prev => ({ ...prev, [relPath]: mode }));
    }

    const selectedList = useMemo(() => Array.from(selected).sort(), [selected]);

    const patterns = useMemo(() => {
        return selectedList.map(rel => {
            const mode = globMode[rel] ?? 'relative';
            if (mode === 'basename') {
                const name = rel.split('/').pop() ?? rel;
                return `**/${name}`;
            }
            return rel;
        });
    }, [selectedList, globMode]);

    if (step === 'glob') {
        return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>Choose glob style</div>
                    <div style={{ fontSize: 11, opacity: 0.7, marginTop: 4 }}>
                        For each folder, pick whether to exclude it at its exact location or by basename anywhere.
                    </div>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: '8px 16px', alignItems: 'center' }}>
                    {selectedList.map(rel => {
                        const mode = globMode[rel] ?? 'relative';
                        const basename = rel.split('/').pop() ?? rel;
                        return (
                            <GlobRow
                                key={rel}
                                relPath={rel}
                                basename={basename}
                                mode={mode}
                                onChange={m => setMode(rel, m)}
                            />
                        );
                    })}
                </div>

                <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                    <VSCodeButton appearance="secondary" onClick={() => setStep('select')}>Back</VSCodeButton>
                    <VSCodeButton
                        onClick={() => onApply(patterns)}
                        disabled={applied || selectedList.length === 0}
                    >
                        {applied ? 'Applied' : `Add ${patterns.length} to files.exclude`}
                    </VSCodeButton>
                    <VSCodeButton appearance="secondary" onClick={onCancel}>Cancel</VSCodeButton>
                </div>
            </div>
        );
    }

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
                <div style={{ fontSize: 13, fontWeight: 600 }}>Heaviest directories in {folderName}</div>
                <div style={{ fontSize: 11, opacity: 0.7, marginTop: 4 }}>
                    Sorted by descendant file count. Expand to see contents. Select folders to exclude, then click Next.
                </div>
            </div>

            <div style={{ fontFamily: 'var(--vscode-editor-font-family)', fontSize: 12 }}>
                {tree.children.map(child => (
                    <TreeRow
                        key={child.relPath}
                        node={child}
                        depth={0}
                        selected={selected}
                        expanded={expanded}
                        onToggleSelect={toggleSelect}
                        onToggleExpand={toggleExpand}
                    />
                ))}
            </div>

            <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                <VSCodeButton onClick={() => setStep('glob')} disabled={selected.size === 0}>
                    Next ({selected.size})
                </VSCodeButton>
                <VSCodeButton appearance="secondary" onClick={onCancel}>Cancel</VSCodeButton>
            </div>
        </div>
    );
}

interface TreeRowProps {
    node: FolderNodeDTO;
    depth: number;
    selected: Set<string>;
    expanded: Set<string>;
    onToggleSelect: (relPath: string, checked: boolean) => void;
    onToggleExpand: (relPath: string) => void;
}

function TreeRow({ node, depth, selected, expanded, onToggleSelect, onToggleExpand }: TreeRowProps) {
    const hasChildren = node.children.length > 0;
    const isExpanded = expanded.has(node.relPath);
    const isChecked = selected.has(node.relPath);
    const indent = depth * 16;

    return (
        <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '2px 0', paddingLeft: indent }}>
                <span
                    onClick={() => hasChildren && onToggleExpand(node.relPath)}
                    style={{
                        display: 'inline-block',
                        width: 14,
                        textAlign: 'center',
                        cursor: hasChildren ? 'pointer' : 'default',
                        opacity: hasChildren ? 0.8 : 0.2,
                        userSelect: 'none',
                    }}
                >
                    {hasChildren ? (isExpanded ? '▾' : '▸') : '·'}
                </span>
                <VSCodeCheckbox
                    checked={isChecked}
                    onChange={(e: any) => onToggleSelect(node.relPath, e.target.checked)}
                />
                <span style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {node.name}
                </span>
                <span style={{ fontVariantNumeric: 'tabular-nums', opacity: 0.7, fontSize: 11 }}>
                    {node.descendantFileCount.toLocaleString()}
                </span>
            </div>
            {isExpanded && hasChildren && node.children.map(child => (
                <TreeRow
                    key={child.relPath}
                    node={child}
                    depth={depth + 1}
                    selected={selected}
                    expanded={expanded}
                    onToggleSelect={onToggleSelect}
                    onToggleExpand={onToggleExpand}
                />
            ))}
        </div>
    );
}

function GlobRow({ relPath, basename, mode, onChange }: { relPath: string; basename: string; mode: GlobMode; onChange: (m: GlobMode) => void }) {
    return (
        <>
            <div style={{ minWidth: 0 }}>
                <div style={{ fontFamily: 'var(--vscode-editor-font-family)', fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {relPath}
                </div>
                <div style={{ fontSize: 11, opacity: 0.6, marginTop: 2 }}>
                    Will write: <code>{mode === 'basename' ? `**/${basename}` : relPath}</code>
                </div>
            </div>
            <VSCodeRadioGroup
                orientation="horizontal"
                onChange={(e: any) => onChange(e.target.value as GlobMode)}
            >
                <VSCodeRadio value="relative" checked={mode === 'relative'}>Relative</VSCodeRadio>
                <VSCodeRadio value="basename" checked={mode === 'basename'}>**/{basename}</VSCodeRadio>
            </VSCodeRadioGroup>
        </>
    );
}
