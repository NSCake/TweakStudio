//
//  commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2021-06-24
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

import { commands, InputBoxOptions, Uri, window } from "vscode";
import { EditorAction, IDAClient } from './api/client';
import HopperClient from './api/hopper';
import IDATokenType, { IDATokenInfo } from './api/ida';
import { REDocument, Xref } from './api/model';
import HopperBootstrap from "./bootstrap/hopper";
import IdaBootstrap from "./bootstrap/ida";
import DocumentManager, { DisassemblerFamily } from "./document-manager";
import { Util } from "./util";
import { cmd, CmdArgs, Commands as CommandsBase } from 'vscode-command-kit';

export const HopperFamily: DisassemblerFamily = {
    scheme: 'hopper',
    client: HopperClient,
    bootstrap: HopperBootstrap
};

export const IDAFamily: DisassemblerFamily = {
    scheme: 'ida',
    client: IDAClient,
    bootstrap: IdaBootstrap
};

export class Commands extends CommandsBase {
    async showXrefPicker(refs: Xref[]) {
        const cmd = (await Util.pickFrom(refs)).action;
        return commands.executeCommand(cmd.command, ...(cmd.arguments ?? []));
    }

    async showPseudocodeFor(ida: IDAClient, target: string | number, name = String(target)) {
        const ref = await ida.locate(target);
        if (ref) {
            commands.executeCommand(ref.action.command, ...(ref.action.arguments ?? []));
        } else {
            window.showErrorMessage(`Could not find a function at ${name}`);
        }
    }

    // Open a new document/database/binary in Hopper or IDA
    @cmd('tweakstudio.open')
    async openAnything(args?: CmdArgs) {
        const [startIn, copyTo] = args?.supplied ?? [];
        const choices = { 'IDA Pro': 'ida.open', 'Hopper': 'hopper.open' };
        const choice = await Util.pickString(Object.keys(choices)) as keyof typeof choices;
        commands.executeCommand(choices[choice], startIn, copyTo);
    }
    @cmd('hopper.open')
    openInHopper(args?: CmdArgs) {
        const [startIn, copyTo] = args?.supplied ?? [];
        DocumentManager.shared.promptToStartNewClient(HopperFamily, startIn, copyTo);
    }
    @cmd('ida.open')
    openInIda(args?: CmdArgs) {
        const [startIn, copyTo] = args?.supplied ?? [];
        DocumentManager.shared.promptToStartNewClient(IDAFamily, startIn, copyTo);
    }
    @cmd('tweakstudio.sim-binary.open')
    async openBinaryFromSimulator() {
        const saveLocation = await Util.getOrPromptForPathSetting(
            'tweakstudio.simulator.binary-save-location',
            "Simulator binary save location not yet configured",
            "Choose save location"
        );

        try {
            const developer = await Util.getDeveloperDirectory();
            const runtimeRootComponents = [
                developer,
                'Platforms/iPhoneOS.platform',
                'Library/Developer/CoreSimulator',
                'Profiles/Runtimes/iOS.simruntime',
                'Contents/Resources/RuntimeRoot'
            ];
            commands.executeCommand(
                'tweakstudio.open',
                runtimeRootComponents.join('/'),
                saveLocation
            );
        } catch (error: any) {
            window.showErrorMessage(error.message);
        }
    }

    // Close a document
    @cmd('tweakstudio.close-document')
    closeDocoument(args: CmdArgs) {
        const doc = args.supplied[0] as REDocument;
        DocumentManager.shared.closeDocument(doc, false);
    }
    @cmd('tweakstudio.delete-document')
    async deleteDocoument(args: CmdArgs) {
        const doc = args.supplied[0] as REDocument;
        if (doc.isProject) {
            const trash = "I'm sure, delete it";
            const choice = await Util.pickString(
                [trash, "Cancel"],
                { placeHolder: "Are you sure you want to delete this project?" }
            );

            if (choice == trash) {
                DocumentManager.shared.deleteDocument(doc);
            }
        } else {
            window.showErrorMessage('Cannot delete unsaved project');
        }
    }

    // For debugging, quickly open a dummy binary
    @cmd('hopper.open-test')
    hopperOpenTest() {
        DocumentManager.shared.startNewClient(HopperBootstrap.testBinary, HopperFamily);
    }
    @cmd('ida.open-test')
    idaOpenTest() {
        DocumentManager.shared.startNewClient(HopperBootstrap.testBinary, IDAFamily);
    }

    // Open a pseudocode document
    @cmd('hopper.view-pseudocode', { internal: true })
    hopperViewPseudocode(args: CmdArgs) {
        const [path, lineno] = args.supplied;
        // `path` already contains information about which client to use
        const port = DocumentManager.shared.activeClient!.id;
        const uri = Uri.parse(path).with({ scheme: 'hopper', authority: port });
        DocumentManager.shared.showDocument(uri, lineno);
    }
    @cmd('ida.view-pseudocode', { internal: true })
    idaViewPseudocode(args: CmdArgs) {
        const [path, lineno] = args.supplied;
        // `path` already contains information about which client to use
        const port = DocumentManager.shared.activeClient!.id;
        const uri = Uri.parse(path).with({ scheme: 'ida', authority: port });
        DocumentManager.shared.showDocument(uri, lineno);
    }

    // "Clean" a pseudocode document
    @cmd('tweakstudio.clean-pseudocode')
    cleanPseudocode() {
        DocumentManager.shared.tryCleanPseudocode();
    }

    // Reload a pseudocode document
    @cmd('tweakstudio.refresh-pseudocode')
    refreshPseudocode() {
        DocumentManager.shared.refreshActiveDocument();
    }

    // Show selrefs from selector strings
    @cmd('ida.show-selrefs', { internal: true })
    async showSelrefs(args: CmdArgs) {
        const [address, hideSpinner] = args.supplied;
        const refs = await DocumentManager.shared.activeClient!
            .listSelrefs(address)
            .finally(hideSpinner);

        this.showXrefPicker(refs);
    }
    // Show xrefs from everything else
    @cmd('ida.show-xrefs', { internal: true })
    async showXrefs(args: CmdArgs) {
        const [address, hideSpinner] = args.supplied;
        const refs = await DocumentManager.shared.activeClient!
            .listXrefs(address)
            .finally(hideSpinner);

        this.showXrefPicker(refs);
    }

    // Add a comment to a virtual document
    @cmd('ida.add-comment')
    idaAddComment() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            let token: IDATokenInfo = await ida.getTokenInfoAtPosition(pos);

            if (ida.canPerformActionOnToken(EditorAction.addComment, token.type)) {
                // Prompt for input
                const comment = await window.showInputBox({ prompt: "Add/edit a comment" });
                if (!comment) return;

                // Submit the comment
                console.log(`Adding comment to line ${pos.lineno}`);
                if (await ida.addComment(pos, comment)) {
                    console.log('Requesting new pseudocode...');
                    DocumentManager.shared.fireActiveURIDidChange();
                } else {
                    window.showErrorMessage('This line cannot have a comment');
                }
            }
        });
    }

    // Clear the comment on the current line of pseudocode
    @cmd('ida.clear-comment')
    idaClearComment() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            if (await ida.clearComment(pos)) {
                DocumentManager.shared.fireActiveURIDidChange();
            } else {
                window.showInformationMessage('There is no comment on this line to clear');
            }
        });
    }

    // List cross references to the symbol or variable under the cursor
    @cmd('ida.list-xrefs')
    idaListXrefs() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            const token: IDATokenInfo = await ida.getTokenInfoAtPosition(pos);
            if (!ida.canPerformActionOnToken(EditorAction.listXrefs, token.type)) return;

            const refs = token.type == IDATokenType.variable
                ? await ida.listLvarXrefs(pos.funcAddr, token.data.lvar)
                : await ida.listXrefs(token.data.obj_ea);

            if (refs.length) {
                this.showXrefPicker(refs);
            } else {
                window.showInformationMessage(`There are no cross references to ${token.data.name}`);
            }
        });
    }

    // Set the type of a variable/symbol in pseudocode
    @cmd('ida.set-type')
    idaSetType() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            const token: IDATokenInfo = await ida.getTokenInfoAtPosition(pos);
            if (!ida.canPerformActionOnToken(EditorAction.setType, token.type)) return;

            const type = await window.showInputBox({
                prompt: `Set type of ${token.data.name}`, value: token.data.type
            });
            if (!type) return;

            const success = token.type == IDATokenType.variable
                ? await ida.setLvarType(pos.funcAddr, token.data.lvar, type)
                : await ida.setSymbolType(token.data.obj_ea, type);

            if (success) {
                DocumentManager.shared.fireActiveURIDidChange();
            } else {
                window.showErrorMessage(`Could not set the type of ${token.data.name} to '${type}'`);
            }
        });
    }

    // Jump to the pseudocode for an address or name
    @cmd('ida.jump-to-address')
    idaJumpToAddress() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida) => {
            const target = await window.showInputBox({ prompt: 'Jump to address or name' });
            if (target) {
                this.showPseudocodeFor(ida, target);
            }
        });
    }

    // Jump to the pseudocode of the function under the cursor
    @cmd('ida.jump-to-function')
    idaJumpToFunction() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            const token: IDATokenInfo = await ida.getTokenInfoAtPosition(pos);
            if (token.type == IDATokenType.symbol) {
                this.showPseudocodeFor(ida, token.data.obj_ea, token.data.name);
            }
        });
    }

    // Rename a variable/symbol in pseudocode
    @cmd('ida.rename')
    idaRename() {
        DocumentManager.tryPerformEditorAction<IDAClient>('ida', async (ida, pos) => {
            let token: IDATokenInfo = await ida.getTokenInfoAtPosition(pos);
            const options: InputBoxOptions = {
                prompt: `Rename ${token.typename}`, value: token.data.name
            };

            // Rename symbol
            if (ida.canPerformActionOnToken(EditorAction.renameSymbol, token.type)) {
                DocumentManager.takeInput(options, async (name: string) => {
                    if (await ida.renameSymbol(token.data.obj_ea, name)) {
                        DocumentManager.shared.fireActiveURIDidChange();
                    } else {
                        window.showErrorMessage(`Could not rename ${token.data.name} to '${name}'`);
                    }
                });
            }
            // Rename variable
            else if (ida.canPerformActionOnToken(EditorAction.renameVar, token.type)) {
                DocumentManager.takeInput(options, async (name: string) => {
                    console.log(`Renaming var ${token.data.name} @${token.data.lvar} to ${name}`);
                    if (await ida.renameLvar(pos.funcAddr, token.data.lvar, name)) {
                        console.log('Requesting new pseudocode...');
                        DocumentManager.shared.fireActiveURIDidChange();
                    } else {
                        window.showErrorMessage(`Could not rename ${token.data.name} to '${name}'`);
                    }
                });
            }
        });
    }

    // Save a document
    @cmd('tweakstudio.save-document')
    saveDocuemnt(args: CmdArgs) {
        const doc = args.supplied[0] as REDocument;
        DocumentManager.shared.saveDocument(doc, doc.defaultSaveAs);
    }
    @cmd('tweakstudio.save-as-document')
    async saveDocumentAs(args: CmdArgs) {
        const doc = args.supplied[0] as REDocument;
        const uri = await window.showSaveDialog({
            title: `Save ${doc.filename} as…`,
            defaultUri: Uri.file(doc.defaultSaveAs)
        });

        if (uri) {
            DocumentManager.shared.saveDocument(doc, uri.fsPath);
        }
    }

    // Switch to a new client
    @cmd('tweakstudio.activate-document')
    activateDocument(args: CmdArgs) {
        const doc = args.supplied[0] as REDocument;
        DocumentManager.shared.activateDocument(doc);
    }

    // Refresh various views
    @cmd('tweakstudio.refresh-procs')
    refreshProcs() {
        DocumentManager.shared.refreshProcs();
    }
    @cmd('tweakstudio.refresh-selectors')
    refreshStrings() {
        DocumentManager.shared.refreshSelectors();
    }
    @cmd('tweakstudio.refresh-strings')
    refreshSelectors() {
        DocumentManager.shared.refreshStrings();
    }
}
