//
//  form-common.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-27
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import { FormFieldDef } from './form-types';
import { FormPanel } from './form-panel';

/** A form is a set of fields the user fills in to complete some task. */
export abstract class Form {
    abstract readonly title: string;
    abstract readonly fields: FormFieldDef[];
    /** Label for the submit button. Defaults to 'Run'. */
    readonly submitLabel?: string;
    /** If true, the panel stays open after a successful submit instead of being disposed. */
    readonly keepOpenAfterSubmit?: boolean;

    /** Called when the user submits the form. Only enabled fields are included in values. */
    abstract onSubmit(values: Record<string, string | string[]>): Promise<void>;

    /** Opens the webview panel for this form, optionally pre-populating fields. */
    show(initialValues?: Record<string, string>): void {
        FormPanel.show(this, initialValues);
    }
}
