//
//  vscode-stub.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-10
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Just enough of the `vscode` module, which only exists in the extension
//  host, for the API client and IDA bootstrap to run under Vitest.
//

/** Error messages the client would have shown */
export const errorMessages: string[] = [];

export const window = {
    showErrorMessage(message: string) {
        errorMessages.push(message);
        return Promise.resolve(undefined);
    },
};

export class TreeItem {
    label?: string;
    command?: unknown;

    constructor(label: string) {
        this.label = label;
    }
}
