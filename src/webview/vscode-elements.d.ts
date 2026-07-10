// Type declarations for VS Code Webview UI Toolkit custom elements used in JSX.
import React from 'react';

type HTMLProps = React.HTMLAttributes<HTMLElement>;

declare module 'react' {
    namespace JSX {
        interface IntrinsicElements {
            'vscode-text-field': HTMLProps & { placeholder?: string; value?: string; name?: string };
            'vscode-text-area': HTMLProps & { placeholder?: string; value?: string; rows?: number; name?: string };
            'vscode-dropdown': HTMLProps & { value?: string; open?: boolean; position?: string };
            'vscode-option': HTMLProps & { value?: string; selected?: boolean };
            'vscode-radio-group': HTMLProps & { orientation?: string; name?: string };
            'vscode-radio': HTMLProps & { value?: string; checked?: boolean };
            'vscode-checkbox': HTMLProps & { checked?: boolean; value?: string; indeterminate?: boolean };
            'vscode-button': HTMLProps & { appearance?: 'primary' | 'secondary' | 'icon'; type?: string };
        }
    }
}
