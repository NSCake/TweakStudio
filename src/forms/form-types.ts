//
//  form-types.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-27
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Shared between extension host and webview — no vscode/node imports allowed.

export type FieldType = 'text' | 'textarea' | 'dropdown' | 'radio' | 'checkboxes' | 'date';

export interface FieldOption {
    value: string;
    label: string;
}

export interface LengthConstraint {
    min?: number;
    max?: number;
}

export interface FieldValidation {
    /** Error message shown when this rule fails. Auto-generated for length constraints; required for pattern. */
    message?: string;
    /** Regex string — tested against the current value (only when non-empty). */
    pattern?: string;
    /** Min/max character count. A default message is generated when message is omitted. */
    length?: LengthConstraint;
}

/** A named group of options rendered as a collapsible section inside a checkboxes field. */
export interface FieldOptionGroup {
    label: string;
    options: FieldOption[];
    /** Collapsed by default when true. Default false. */
    collapsedByDefault?: boolean;
}

export interface FormFieldDef {
    key: string;
    label: string;
    /** Whether this field must be filled in before submission. */
    required: boolean;
    /** Place this field in the primary (left) column. Defaults to the secondary (right) column. */
    primary?: boolean;
    type: FieldType;
    /** Flat list of choices for dropdown/radio/checkboxes fields. */
    options?: FieldOption[];
    /**
     * Named groups of options for checkboxes fields.
     * Rendered after any flat `options`, each group as a collapsible section.
     */
    optionGroups?: FieldOptionGroup[];
    /** Pre-filled value; also shown as the default hint for optional fields. */
    defaultValue?: string | string[];
    /** Short hint text shown below the control. */
    description?: string;
    /** As-you-type validation rules. Checked in order; first failure wins. */
    validation?: FieldValidation[];
    /** Minimum number of items that must be selected (checkboxes only). Blocks submission without affecting layout. */
    minItems?: number;
}

export interface FormDef {
    title: string;
    fields: FormFieldDef[];
    /** Label for the submit button. Defaults to 'Run'. */
    submitLabel?: string;
}

// Extension → Webview
export type ExtToWebviewMessage =
    | { type: 'init'; form: FormDef; initialValues?: Record<string, string> }
    | { type: 'running' }
    | { type: 'submitted' }
    | { type: 'field-errors'; errors: Record<string, string> }
    | { type: 'error'; message: string };

/** Thrown by Form.onSubmit when the Python validator returns per-field errors. */
export class FieldValidationError extends Error {
    constructor(public readonly fieldErrors: Record<string, string>) {
        super('Field validation failed');
    }
}

// Webview → Extension
export type WebviewToExtMessage =
    | { type: 'ready' }
    | { type: 'submit'; values: Record<string, string | string[]> }
    | { type: 'cancel' };
