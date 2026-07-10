//
//  FormRenderer.tsx
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-27
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import { useState, useMemo } from 'react';
import {
    VSCodeButton,
    VSCodeCheckbox,
    VSCodeDropdown,
    VSCodeOption,
    VSCodeRadio,
    VSCodeRadioGroup,
    VSCodeTextArea,
    VSCodeTextField,
} from '@vscode/webview-ui-toolkit/react';
import { FormDef, FormFieldDef, FieldOption, FieldOptionGroup } from '../forms/form-types';

function validateField(field: FormFieldDef, value: string): string | null {
    if (!field.validation || value.length === 0) return null;
    for (const rule of field.validation) {
        if (rule.length) {
            const { min, max } = rule.length;
            if (min !== undefined && value.length < min) {
                return rule.message ?? (max !== undefined
                    ? `Must be between ${min} and ${max} characters`
                    : `Must be at least ${min} characters`);
            }
            if (max !== undefined && value.length > max) {
                return rule.message ?? `Must be at most ${max} characters`;
            }
        }
        if (rule.pattern !== undefined && !new RegExp(rule.pattern).test(value)) {
            return rule.message ?? 'Invalid format';
        }
    }
    return null;
}

interface Props {
    form: FormDef;
    initialValues?: Record<string, string>;
    isRunning?: boolean;
    runError?: string | null;
    pythonErrors?: Record<string, string>;
    onSubmit: (values: Record<string, string | string[]>) => void;
}

export function FormRenderer({ form, initialValues, isRunning, runError, pythonErrors, onSubmit }: Props) {
    const [values, setValues] = useState<Record<string, string | string[]>>(() => {
        const init: Record<string, string | string[]> = {};
        for (const f of form.fields) {
            init[f.key] = initialValues?.[f.key] ?? f.defaultValue ?? (f.type === 'checkboxes' ? [] : '');
        }
        return init;
    });

    const [errors, setErrors] = useState<Record<string, string | null>>({});

    function setValue(key: string, value: string | string[]) {
        setValues(prev => ({ ...prev, [key]: value }));
        const field = form.fields.find(f => f.key === key);
        if (field && typeof value === 'string') {
            setErrors(prev => ({ ...prev, [key]: validateField(field, value) }));
        }
    }

    function toggleCheckboxOption(key: string, option: string, checked: boolean) {
        setValues(prev => {
            const current = (prev[key] as string[]) ?? [];
            return {
                ...prev,
                [key]: checked ? [...current, option] : current.filter(v => v !== option),
            };
        });
    }

    const canSubmit = useMemo(() => {
        for (const f of form.fields) {
            const val = values[f.key];
            if (f.required && (typeof val === 'string' && val.length === 0)) return false;
            if (f.minItems !== undefined && Array.isArray(val) && val.length < f.minItems) return false;
            if (errors[f.key]) return false;
        }
        return true;
    }, [form.fields, values, errors]);

    function handleSubmit() {
        onSubmit({ ...values });
    }

    const requiredFields = form.fields.filter(f => f.primary);
    const optionalFields = form.fields.filter(f => !f.primary);

    function renderField(field: FormFieldDef) {
        return (
            <FieldRow
                key={field.key}
                field={field}
                value={values[field.key]}
                error={errors[field.key] ?? pythonErrors?.[field.key] ?? null}
                disabled={isRunning}
                onChange={val => setValue(field.key, val)}
                onCheckboxToggle={(opt, checked) => toggleCheckboxOption(field.key, opt, checked)}
            />
        );
    }

    return (
        <div style={{ height: 'calc(100vh - 32px)', display: 'flex', flexDirection: 'column' }}>
            <div style={{ display: 'flex', gap: '24px', flex: 1, minHeight: 0 }}>
                <div style={{ flex: '1 1 0', minWidth: 0, display: 'flex', flexDirection: 'column' }}>
                    {requiredFields.map(renderField)}
                </div>
                {optionalFields.length > 0 && (
                    <div style={{ flex: '1 1 0', minWidth: 0, overflowY: 'auto' }}>
                        {optionalFields.map(renderField)}
                    </div>
                )}
            </div>
            <div className="actions">
                <VSCodeButton onClick={handleSubmit} disabled={!canSubmit || !!isRunning}>
                    {isRunning ? 'Running…' : (form.submitLabel ?? 'Run')}
                </VSCodeButton>
            </div>
            {runError && (
                <div style={{ marginTop: 8, color: 'var(--vscode-errorForeground)', whiteSpace: 'pre-wrap' }}>
                    {runError}
                </div>
            )}
        </div>
    );
}

interface FieldRowProps {
    field: FormFieldDef;
    value: string | string[];
    error: string | null;
    disabled?: boolean;
    onChange: (value: string | string[]) => void;
    onCheckboxToggle: (option: string, checked: boolean) => void;
}

function FieldRow({ field, value, error, disabled, onChange, onCheckboxToggle }: FieldRowProps) {
    const isFlexRow = field.required && field.type === 'textarea';
    const flexStyle = isFlexRow ? { flex: 1, display: 'flex', flexDirection: 'column' as const, minHeight: 0 } : undefined;

    const hints = (
        <>
            {field.description && <div className="field-hint">{field.description}</div>}
            {error && <div style={{ color: 'var(--vscode-errorForeground)', fontSize: '11px', marginTop: '2px' }}>{error}</div>}
        </>
    );

    const control = (
        <div className="field-wrapper" style={flexStyle}>
            <FieldControl
                field={field}
                value={value}
                flexible={isFlexRow}
                disabled={disabled}
                onChange={onChange}
                onCheckboxToggle={onCheckboxToggle}
            />
            {hints}
        </div>
    );

    return (
        <div className="form-row" style={flexStyle}>
            <label>{field.label}{(field.required || !!field.minItems) && ' *'}</label>
            {control}
        </div>
    );
}

interface ControlProps {
    field: FormFieldDef;
    value: string | string[];
    flexible?: boolean;
    disabled?: boolean;
    onChange: (value: string | string[]) => void;
    onCheckboxToggle: (option: string, checked: boolean) => void;
}

function FieldControl({ field, value, flexible, disabled, onChange, onCheckboxToggle }: ControlProps) {
    switch (field.type) {
        case 'text':
            return (
                <VSCodeTextField
                    placeholder={String(field.defaultValue ?? '')}
                    value={value as string}
                    disabled={disabled}
                    onInput={(e: any) => onChange(e.target.value)}
                />
            );

        case 'date':
            return (
                <input
                    type="date"
                    value={value as string}
                    disabled={disabled}
                    onChange={(e) => onChange(e.target.value)}
                    style={{
                        background: 'var(--vscode-input-background)',
                        color: 'var(--vscode-input-foreground)',
                        border: '1px solid var(--vscode-input-border, var(--vscode-dropdown-border, transparent))',
                        padding: '4px 8px',
                        fontFamily: 'inherit',
                        fontSize: 'inherit',
                        colorScheme: 'dark light',
                    }}
                />
            );

        case 'textarea':
            return flexible ? (
                <VSCodeTextArea
                    className="flex-textarea"
                    placeholder={String(field.defaultValue ?? '')}
                    value={value as string}
                    disabled={disabled}
                    onInput={(e: any) => onChange(e.target.value)}
                />
            ) : (
                <VSCodeTextArea
                    rows={6}
                    placeholder={String(field.defaultValue ?? '')}
                    value={value as string}
                    disabled={disabled}
                    onInput={(e: any) => onChange(e.target.value)}
                />
            );

        case 'dropdown':
            return (
                <VSCodeDropdown
                    value={value as string}
                    disabled={disabled}
                    onChange={(e: any) => onChange(e.target.value)}
                >
                    {(field.options ?? []).map((opt: FieldOption) => (
                        <VSCodeOption
                            key={opt.value}
                            value={opt.value}
                            selected={value === opt.value}
                        >
                            {opt.label}
                        </VSCodeOption>
                    ))}
                </VSCodeDropdown>
            );

        case 'radio':
            return (
                <VSCodeRadioGroup
                    orientation="vertical"
                    disabled={disabled}
                    onChange={(e: any) => onChange(e.target.value)}
                >
                    {(field.options ?? []).map((opt: FieldOption) => (
                        <VSCodeRadio
                            key={opt.value}
                            value={opt.value}
                            checked={value === opt.value}
                        >
                            {opt.label}
                        </VSCodeRadio>
                    ))}
                </VSCodeRadioGroup>
            );

        case 'checkboxes': {
            const selected = (value as string[]) ?? [];

            const renderOpt = (opt: FieldOption) => (
                <VSCodeCheckbox
                    key={opt.value}
                    value={opt.value}
                    checked={selected.includes(opt.value)}
                    disabled={disabled}
                    onChange={(e: any) => onCheckboxToggle(opt.value, e.target.checked)}
                >
                    {opt.label}
                </VSCodeCheckbox>
            );

            return (
                <div>
                    {(field.options ?? []).map(renderOpt)}
                    {(field.optionGroups ?? []).map((group: FieldOptionGroup) => (
                        <details key={group.label} open={!group.collapsedByDefault} style={{ marginTop: 4 }}>
                            <summary style={{ cursor: 'pointer', fontSize: '11px', opacity: 0.7, marginBottom: 2, userSelect: 'none' }}>
                                {group.label}
                            </summary>
                            {group.options.map(renderOpt)}
                        </details>
                    ))}
                </div>
            );
        }
    }
}
