//
//  Created by Tanner Bennett on 30/09/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import { Util } from '../../util';
// import { ProblemsToCodeownersToFileLocs } from './problem-parsing';  // File removed

// Stub type for now
type ProblemsToCodeownersToFileLocs = any;

export type JiraCSVOptions = {
    /** Defaults to per-codeowner-per-type */
    ticketGranularity?: 'per-codeowner-per-type' | 'per-file-per-type' | 'per-problem';
    /** Defaults to P2 */
    priority?: 'P1' | 'P2' | 'P3';
    /** Defaults to TweakStudio */
    reporter?: string;
    /** Defaults to empty */
    assignee?: string;
    /** Defaults to false */
    putFilenameInTitle?: boolean;
    /** Whether to turn "problem" into "'problem' warnings/errors'. Defaults to false */
    problemNeedsPlurality? : boolean;
}

/**
 * Create one ticket per owner/file/probmlem.
 *
 * `type` could be "Failing Test(s)" or a warning/error description.
 * If `type` is NOT a warning/error description, set */
type TicketAccumulator = {
    byOwner: { type: string, codeowner: string, problems: string[] }[],
    byFile: { type: string, codeowner: string, file: string, problems: string[] }[],
    byProblem: { type: string, codeowner: string, problem: string }[],
}

type JiraKey = 'Issue Type' | 'Summary' | 'Description' | 'Assignee' | 'Reporter' | 'Priority';
type JiraTicket = {
    [key in JiraKey]: string;
}

export class JiraUtils {
    /** For problems-codeowner-files */
    private static defaultJiraCSVOptions(granularity: JiraCSVOptions['ticketGranularity']): Required<JiraCSVOptions> {
        return {
            ticketGranularity: granularity || 'per-codeowner-per-type',
            priority: 'P2',
            reporter: 'TweakStudio',
            assignee: '',
            putFilenameInTitle: false,
            problemNeedsPlurality: false,
        };
    }

    /** Given a `ProblemsToCodeownersToFileLocs` (as a string), convert the problems into Jira tickets as CSV */
    static createCSVTicketsFromProblems(problemsJSON: string, _options?: JiraCSVOptions): string {
        const options: Required<JiraCSVOptions> = {
            ...this.defaultJiraCSVOptions('per-codeowner-per-type'),
            ..._options,
        };

        const problems: ProblemsToCodeownersToFileLocs = JSON.parse(problemsJSON);
        const tickets: TicketAccumulator = {
            byOwner: [],
            byFile: [],
            byProblem: [],
        };

        for (const [problemType, codeownersToFileLocs] of Object.entries(problems)) {
            for (let [codeowner, problems] of Object.entries(codeownersToFileLocs as Record<string, string[]>)) {
                // codeowner = codeowner
                //     .split(' ')
                //     .map(Util.displayNameFromCodeowner)
                //     .join(' ');

                switch(options?.ticketGranularity) {
                    case 'per-codeowner-per-type':
                        tickets.byOwner.push({ codeowner, problems, type: problemType });
                        break;
                    case 'per-file-per-type':
                        // TODO
                        // for (const fileLoc of fileLocs) {
                        //     tickets.byFile.push({ codeowner, problem, file: fileLoc });
                        // }
                        break;
                    case 'per-problem':
                        for (const problem of problems as string[]) {
                            tickets.byProblem.push({ codeowner, problem, type: problemType });
                        }
                        break;
                    default:
                        throw new Error('Invalid ticket granularity');
                }
            }
        }

        const jiraTickets = this.ticketsFromAccumulator(tickets, options);
        return this.createCSV(jiraTickets);
    }

    static createCSVTicketsFromText(problemsText: string, _options?: JiraCSVOptions): string {
        const options: Required<JiraCSVOptions> = {
            ...this.defaultJiraCSVOptions('per-codeowner-per-type'),
            ..._options,
        };

        const problems = problemsText.split('\n\n')
            .map(p => p.split('\n'))
            .map(([type, codeowner, ...problem]) => {
                // codeowner = Util.displayNameFromCodeowner(codeowner);
                return { type, codeowner, problems: problem };
            });

        const tickets: TicketAccumulator = {
            byOwner: problems,
            byFile: [],
            byProblem: [],
        };

        const jiraTickets = this.ticketsFromAccumulator(tickets, options);
        return this.createCSV(jiraTickets);
    }

    private static problemsPlurality(problems: string[]): 'warning(s)' | 'error(s)' | 'problems' {
        const hasErrors = problems.some(p => p.includes('error'));
        const hasWarnings = problems.some(p => p.includes('warning'));

        if (hasErrors && hasWarnings) {
            return 'problems';
        } else if (hasErrors) {
            return 'error(s)';
        } else if (hasWarnings) {
            return 'warning(s)';
        } else {
            return 'problems';
        }
    }

    private static descriptionFromProblems(problems: string[], plurality: string): string {
        const reformattedProblems = problems
            .map(p => p.replace(/: (warning|error):/, ':\n\t$1'))
            // .map(p => p.split('~~'))
        return `Please resolve the following ${plurality}:\n\n{code}${problems.join('\n\n')}{code}`;
    }

    private static filenameFromProblem(problem: string): string {
        return problem.split(': ')[0].split('/').pop()!;
    }

    private static ticketsFromAccumulator(accumulator: TicketAccumulator, options: Required<JiraCSVOptions>): JiraTicket[] {
        switch(options.ticketGranularity) {
            case 'per-codeowner-per-type':
                return accumulator.byOwner.map(({ type, codeowner, problems }) => {
                    codeowner = codeowner || 'Unowned';
                    const plurality = this.problemsPlurality(problems);
                    const description = this.descriptionFromProblems(problems, plurality);
                    const ticketProblem = options.problemNeedsPlurality
                         ? `'${type}' ${plurality}` : type;
                    const summary = `${codeowner} — ${ticketProblem}`;

                    const ticket: JiraTicket = {
                        'Issue Type': 'Task',
                        'Assignee': options.assignee,
                        'Reporter': options.reporter,
                        'Priority': options.priority,
                        'Summary': summary,
                        'Description': `"${description}"`,
                    };

                    return ticket;
                });
            case 'per-file-per-type':
                return [];
            case 'per-problem':
                return accumulator.byProblem.map(({ type, codeowner, problem }) => {
                    codeowner = codeowner || 'Unowned';
                    const plurality = this.problemsPlurality([problem]);
                    const description = this.descriptionFromProblems([problem], plurality);
                    const filename = this.filenameFromProblem(problem);
                    const ticketProblem = options.problemNeedsPlurality
                         ? `'${type}' ${plurality}` : type;
                    const summary = options.putFilenameInTitle
                        ? `${codeowner} — ${filename}: ${ticketProblem}`
                        : `${codeowner} — ${ticketProblem}`;

                    const ticket: JiraTicket = {
                        'Issue Type': 'Task',
                        'Assignee': options.assignee,
                        'Reporter': options.reporter,
                        'Priority': options.priority,
                        'Summary': summary,
                        'Description': `"${description}"`,
                    };

                    return ticket;
                });
            default:
                throw new Error('Invalid ticket granularity');
        }
    }

    private static createCSV(tickets: JiraTicket[]): string {
        const headers = Object.keys(tickets[0]) as JiraKey[];
        const csv = [headers.join(',')];

        for (const ticket of tickets) {
            const row: string[] = [];
            for (const header of headers) {
                row.push(ticket[header]);
            }
            csv.push(row.join(','));
        }

        return csv.join('\n');
    }
}
