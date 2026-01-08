//
//  Created by Tanner Bennett on 29/09/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window } from 'vscode';
import { Flow, FlowStep } from './flow-common';
import { Util } from '../util';
// import { ProblemIterator, ProblemParser, ProblemsToCodeownersToFileLocs } from '../commands/lib/problem-parsing';  // File removed

// Stub types for now
type ProblemIterator = any;
type ProblemParser = any;
type ProblemsToCodeownersToFileLocs = any;

enum ProblemParserFormat {
    BuildkiteLog = 'Buildkite Log',
    XcodeProblems = 'Xcode Problems',
    VSCProblemsPaneJSON = 'VS Code Problems Pane JSON',
}

enum ProblemParserInputType {
    Clipboard = 'Clipboard',
    File = 'File',
}

export class ProblemParserFlow extends Flow {
    title = 'Breakdown Build Problems by Codeowner';

    private parsingMethod?: (text: string) => ProblemIterator;
    private formatDescription?: [string, string];
    private inputFuture?: () => Thenable<string>;
    private outputFilename?: string;

    // TODO: Restore when problem-parsing.ts is reimplemented
    // private parseFormat: Record<ProblemParserFormat, (text: string) => ProblemIterator> = {
    //     [ProblemParserFormat.BuildkiteLog]: ProblemParser.filterBuildLinesForCodeownerBreakdown_buildkite,
    //     [ProblemParserFormat.XcodeProblems]: ProblemParser.filterBuildLinesForCodeownerBreakdown_xcode,
    //     [ProblemParserFormat.VSCProblemsPaneJSON]: ProblemParser.filterBuildLinesForCodeownerBreakdown_vscode,
    // };

    /** Noun and plurality */
    private formatDescriptions: Record<ProblemParserFormat, [string, string]> = {
        [ProblemParserFormat.BuildkiteLog]: ['Buildkite log', 'is'],
        [ProblemParserFormat.XcodeProblems]: ['copied Xcode problems', 'are'],
        [ProblemParserFormat.VSCProblemsPaneJSON]: ['VS Code problems JSON', 'is'],
    };

    private inputFutures: Record<ProblemParserInputType, () => Thenable<string>> = {
        [ProblemParserInputType.Clipboard]: this.readClipboard,
        [ProblemParserInputType.File]: this.chooseAndReadFile,
    };

    private readClipboard(): Thenable<string> {
        return vscode.env.clipboard.readText();
    }

    private async chooseAndReadFile(): Promise<string> {
        // Show file picker
        return Util.chooseAndReadFile(`Open the file containing the ${this.formatDescription}`);
    }

    steps = [
        async () => {
            this.parsingMethod = undefined;

            const buttons = Util.messageItemsWithCloseAffordance([
                ProblemParserFormat.BuildkiteLog,
                ProblemParserFormat.XcodeProblems,
                ProblemParserFormat.VSCProblemsPaneJSON,
            ]);
            const choice = await window.showInformationMessage(this.title, {
                modal: true,
                detail: [
                    'This flow will accept a Buildkite log file, or problems copied directly ',
                    'out of Xcode\'s "Problems" pane. The output will be saved to a JSON file ',
                    'arranged as a map of problem types to codeowners, and each codeowner mapped ',
                    'to a list of problems they own.\n\nThe result of this flow can be used in the ',
                    '"Generate CSV JIRA Tickets from Problems JSON" command to create a CSV file ',
                    'that can be used to create tickets in Jira for each problem.\n\n',
                    'Select an option below to continue. ',
                ].join('')
            }, ...buttons);

            this.abortUnless(choice);
            // TODO: Restore when problem-parsing.ts is reimplemented
            // this.parsingMethod = this.parseFormat[choice.title];
            this.formatDescription = this.formatDescriptions[choice.title];
        },
        async () => {
            this.abortUnless(this.formatDescription);

            const buttons = Util.messageItemsWithCloseAffordance([
                ProblemParserInputType.File,
                ProblemParserInputType.Clipboard,
            ]);
            const choice = await window.showInformationMessage(this.title, {
                modal: true,
                detail: [
                    // "Where is the Buildkite log | Where are the copied Xode problems?"
                    `Where ${this.formatDescription[1]} the ${this.formatDescription[0]}?`,
                ].join('')
            }, ...buttons);

            this.abortUnless(choice);
            this.inputFuture = this.inputFutures[choice.title];
        },
        async () => {
            this.outputFilename = await window.showInputBox({
                prompt: 'Save as…',
                value: `problems-by-owner-${Util.dateString(true)}.json`,
                validateInput: (input) => {
                    // Must not be empty
                    if (!input) {
                        return 'Filename cannot be empty';
                    }

                    return undefined;
                }
            });
            this.abortUnless(this.outputFilename);
        },
        async () => {
            await this.parseStep();
        },
    ]

    private parseStep = async () => {
        if (!this.inputFuture) {
            throw new Error('Cannot parse problems without an input source');
        }
        if (!this.parsingMethod) {
            throw new Error('Attempted to parse problems without having selected a format');
        }
        if (!this.outputFilename) {
            throw new Error('Cannot parse problems without an output filename');
        }

        const text = await this.inputFuture();

        const codeownerLines = await Util.codeowners();

        // TODO: Restore when problem-parsing.ts is reimplemented
        const problems: any = {}; // this.parsingMethod(text);
        const breakdown: any = {}; // ProblemParser.breakdownProblemsByOwner(problems, codeownerLines);

        // The breakdown will be saved to a new file
        const newFileURI = Util.workspaceFileURI(this.outputFilename);
        // Save and open the file
        await Util.createOrReplaceFile(newFileURI, JSON.stringify(breakdown, null, 4), true);
    }
}
