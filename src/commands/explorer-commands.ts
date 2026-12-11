//
//  explorer-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-04-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { Commands, cmd, CmdArgs } from 'vscode-command-kit';
import { Util } from '../util';
import {
    analyzeMachODependencies,
    graphToDot,
    graphToMermaid,
    renderDotToPng,
    GraphDirection,
} from './lib/macho-deps';
import { TargetArgs, targetPath } from './lib/targets';

type MachODepsFormat = 'dot' | 'mermaid' | 'png';

export class ExplorerCommands extends Commands {

    /** Accepts the bundle from the Explorer, a Cr4ckstore App Library row, or a named `uri`/`path`/`node`. */
    @cmd('tweakstudio.explorer.analyzeMachODeps', { progress: 'Analyzing Mach-O dependencies…' })
    async analyzeMachODeps(args: CmdArgs<TargetArgs>) {
        const bundlePath = targetPath(args);
        if (!bundlePath) {
            window.showErrorMessage('No .app or .framework bundle selected');
            return;
        }

        const ext = path.extname(bundlePath).toLowerCase();
        if (ext !== '.app' && ext !== '.framework') {
            window.showErrorMessage('Selected item is not an .app or .framework bundle');
            return;
        }

        // Read behavior from settings
        const config = vscode.workspace.getConfiguration('tweakstudio.machoDeps');
        let formats = config.get<MachODepsFormat[]>('formats', ['mermaid']);
        if (!Array.isArray(formats) || formats.length === 0) formats = ['mermaid'];
        const direction = config.get<GraphDirection>('direction', 'LR');
        const includeSystemFrameworks = config.get<boolean>('includeSystemFrameworks', false);
        const openAfterGenerate = config.get<boolean>('openAfterGenerate', true);

        const graph = await analyzeMachODependencies(bundlePath, { includeSystemFrameworks });
        const generatedOn = Util.dateString(true);
        const stem = path.basename(bundlePath, ext);

        // DOT source is needed both for the .dot file and to render a PNG
        const dot = graphToDot(graph, generatedOn, direction);
        const generated: Uri[] = [];

        if (formats.includes('dot')) {
            const dotPath = Util.tempFile(`${stem}-macho-deps.dot`);
            await Util.createOrReplaceFile(dotPath, dot);
            generated.push(Uri.file(dotPath));
        }

        if (formats.includes('mermaid')) {
            const mdPath = Util.tempFile(`${stem}-macho-deps.md`);
            await Util.createOrReplaceFile(mdPath, graphToMermaid(graph, generatedOn, direction));
            generated.push(Uri.file(mdPath));
        }

        if (formats.includes('png')) {
            const pngPath = Util.tempFile(`${stem}-macho-deps.png`);
            try {
                await renderDotToPng(dot, pngPath);
                generated.push(Uri.file(pngPath));
            } catch (error: any) {
                // Missing Graphviz shouldn't abort the other formats
                window.showWarningMessage(error.message);
            }
        }

        if (generated.length === 0) {
            window.showWarningMessage('No Mach-O dependency graph was generated.');
            return;
        }

        if (openAfterGenerate) {
            for (const uri of generated) {
                await this.openGraphFile(uri);
            }
        }

        // The files are real, on disk in the temp folder — offer a way to find them,
        // since the Markdown preview (a read-only webview) hides the underlying file.
        // NOT awaited: this method runs inside the command's withProgress() scope, so
        // blocking on the notification would keep the progress indicator up until the
        // user dismissed it. Fire-and-forget lets the command return and progress clear.
        const reveal = 'Reveal in Finder';
        window.showInformationMessage(
            `Traced ${graph.nodes.length} binaries and ${graph.edges.length} dependencies in ${graph.bundleName}`,
            reveal
        ).then(choice => {
            if (choice === reveal) {
                vscode.commands.executeCommand('revealFileInOS', generated[0]);
            }
        });
    }

    /** Open a generated graph file using the viewer best suited to its format. */
    private async openGraphFile(uri: Uri) {
        switch (path.extname(uri.fsPath).toLowerCase()) {
            case '.md':
                // Open the editable document first (so it can be saved, revealed, and
                // shared), then render the Mermaid diagram in a preview beside it.
                await window.showTextDocument(uri, { preview: false });
                await vscode.commands.executeCommand('markdown.showPreviewToSide', uri);
                break;
            case '.png':
                // Open in VS Code's image viewer
                await vscode.commands.executeCommand('vscode.open', uri);
                break;
            default:
                await window.showTextDocument(uri);
                break;
        }
    }

    @cmd('tweakstudio.explorer.copyItemToFolder')
    async copyItemToFolder(args: CmdArgs) {
        const destFolderUri = args.uri;
        if (!destFolderUri) return;

        const sourceUri = await Util.chooseFile({
            allowClipboard: true,
            title: 'Copy Item to Folder',
        });

        if (!sourceUri) return;

        const destPath = path.join(destFolderUri.fsPath, path.basename(sourceUri.fsPath));

        // Prompt to overwrite if the file already exists (same behavior as packIPA)
        if (!await this.confirmOverwrite(destPath)) return;

        try {
            await vscode.workspace.fs.copy(sourceUri, Uri.file(destPath), { overwrite: true });
        } catch (error: any) {
            window.showErrorMessage(`Failed to copy file: ${error.message}`);
        }
    }

    // Utilities //

    private async confirmOverwrite(targetPath: string): Promise<boolean> {
        if (!fs.existsSync(targetPath)) return true;

        const filename = path.basename(targetPath);
        const choice = await window.showWarningMessage(
            `${filename} already exists. Replace it?`,
            { modal: true },
            'Replace',
            'Cancel'
        );

        if (choice !== 'Replace') return false;

        // Delete existing item so copy produces a clean replace, not a merge
        await vscode.workspace.fs.delete(Uri.file(targetPath), { recursive: true });
        return true;
    }
}
