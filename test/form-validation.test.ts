//
//  form-validation.test.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-11-23
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as assert from 'assert';
import { FormFieldDef } from '../src/forms/form-types';
import { validateFormValues, withDefaults } from '../src/forms/form-validation';

const FIELDS: FormFieldDef[] = [
    {
        key: 'title', label: 'Title', required: true, type: 'text',
        validation: [{ length: { min: 15, max: 90 } }],
    },
    { key: 'notes', label: 'Notes', required: false, type: 'textarea' },
    {
        key: 'severity', label: 'Severity', required: false, type: 'dropdown',
        options: [{ value: 'HIGH', label: 'High' }, { value: 'LOW', label: 'Low' }],
        defaultValue: 'LOW',
    },
    {
        key: 'count', label: 'Count', required: false, type: 'text', defaultValue: '1',
        validation: [{ pattern: '^\\d+$', message: 'Must be a positive integer' }],
    },
    {
        key: 'tags', label: 'Tags', required: false, type: 'checkboxes', minItems: 1,
        options: [{ value: 'A', label: 'A' }],
        optionGroups: [{ label: 'More', options: [{ value: 'B', label: 'B' }] }],
        defaultValue: [],
    },
];

suite("Form value validation", () => {
    const valid = () => withDefaults(FIELDS, { title: 'A long enough title', tags: ['A', 'B'] });

    test("Accepts complete values with defaults applied", () => {
        assert.deepStrictEqual(validateFormValues(FIELDS, valid()), {});
    });

    test("Defaults do not override provided values", () => {
        const values = withDefaults(FIELDS, { severity: 'HIGH' });
        assert.strictEqual(values['severity'], 'HIGH');
        assert.strictEqual(values['count'], '1');
    });

    test("Reports missing required fields", () => {
        const values = valid();
        values['title'] = '';
        assert.deepStrictEqual(validateFormValues(FIELDS, values), { title: 'Required' });
    });

    test("Applies length and pattern rules", () => {
        const errors = validateFormValues(FIELDS, { ...valid(), title: 'Too short', count: '-1' });
        assert.strictEqual(errors['title'], 'Must be between 15 and 90 characters');
        assert.strictEqual(errors['count'], 'Must be a positive integer');
    });

    test("Rejects choices outside the options, including groups", () => {
        const errors = validateFormValues(FIELDS, { ...valid(), severity: 'CRITICAL', tags: ['B', 'C'] });
        assert.strictEqual(errors['severity'], 'Must be one of: HIGH, LOW');
        assert.strictEqual(errors['tags'], 'Unknown option(s): C');
    });

    test("Enforces minItems and value shapes", () => {
        const errors = validateFormValues(FIELDS, { ...valid(), tags: [], severity: ['HIGH'] });
        assert.strictEqual(errors['tags'], 'Select at least one option');
        assert.strictEqual(errors['severity'], 'Must be a string');
    });

    test("Rejects unknown fields", () => {
        assert.deepStrictEqual(validateFormValues(FIELDS, { ...valid(), sevrity: 'HIGH' }), { sevrity: 'Unknown field' });
    });
});
