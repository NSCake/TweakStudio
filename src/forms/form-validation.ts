//
//  form-validation.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-11-23
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Shared between extension host and webview — no vscode/node imports allowed.

import { FieldOption, FormFieldDef } from './form-types';

export type FormValues = Record<string, string | string[]>;

/** Every choice a dropdown/radio/checkboxes field accepts, including grouped options. */
export function allOptions(field: FormFieldDef): FieldOption[] {
    return [...(field.options ?? []), ...(field.optionGroups ?? []).flatMap(g => g.options)];
}

/** Checks a single string value against the field's `validation` rules. Empty values always pass. */
export function validateFieldValue(field: FormFieldDef, value: string): string | null {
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

/** Fills in `defaultValue` for fields absent from `values`, as the form UI pre-populates them. */
export function withDefaults(fields: FormFieldDef[], values: FormValues): FormValues {
    const result: FormValues = { ...values };
    for (const f of fields) {
        if (result[f.key] === undefined && f.defaultValue !== undefined) {
            result[f.key] = f.defaultValue;
        }
    }
    return result;
}

/**
 * Validates a complete set of submitted values against the field definitions.
 * Returns field key → error message; empty when everything passes.
 */
export function validateFormValues(fields: FormFieldDef[], values: FormValues): Record<string, string> {
    const errors: Record<string, string> = {};
    const known = new Set(fields.map(f => f.key));
    for (const key of Object.keys(values)) {
        if (!known.has(key)) errors[key] = 'Unknown field';
    }

    for (const f of fields) {
        const value = values[f.key];
        const error = f.type === 'checkboxes' ? checkList(f, value) : checkScalar(f, value);
        if (error) errors[f.key] = error;
    }
    return errors;
}

function checkScalar(f: FormFieldDef, value: string | string[] | undefined): string | null {
    if (value === undefined || value === '') {
        return f.required ? 'Required' : null;
    }
    if (typeof value !== 'string') return 'Must be a string';

    const choices = allOptions(f);
    if (choices.length > 0 && !choices.some(o => o.value === value)) {
        return `Must be one of: ${choices.map(o => o.value).join(', ')}`;
    }
    return validateFieldValue(f, value);
}

function checkList(f: FormFieldDef, value: string | string[] | undefined): string | null {
    const list = value ?? [];
    if (!Array.isArray(list)) return 'Must be a list';

    const min = Math.max(f.minItems ?? 0, f.required ? 1 : 0);
    if (list.length < min) {
        return min === 1 ? 'Select at least one option' : `Select at least ${min} options`;
    }
    const choices = new Set(allOptions(f).map(o => o.value));
    const invalid = list.filter(v => !choices.has(v));
    if (invalid.length > 0) return `Unknown option(s): ${invalid.join(', ')}`;
    return null;
}
