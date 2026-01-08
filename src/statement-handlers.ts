//
//  statement-handlers.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2023-08-22
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

/** A class for parsing gherkin requirements into RequirementsKit statement handlers */
export class RequirementsParser {

    /** Parse some gherkin requirements into statement handlers with leading whitespace */
    public static parseRequirements(requirements: string): string {
        return this.parse(requirements, true);
    }

    /** Parse some gherkin requirements into statement handlers, with or without leading whitespace */
    public static parse(requirements: string, leadingWhitespace: boolean): string {
        const lines = requirements.split('\n');

        // Group lines into 3 categories: givens, whens, and thens
        // Givens start with "given" and subsequent givens start with "and"
        // until a "when" is encountered, and so on and so forth
        const givens: string[] = [];
        const whens: string[] = [];
        const thens: string[] = [];
        let current: string[] = givens;

        for (let line of lines) {
            line = line.trim();
            line = line[0].toLowerCase() + line.slice(1);

            if (line.startsWith('given')) {
                current = givens;
            } else if (line.startsWith('when')) {
                current = whens;
            } else if (line.startsWith('then')) {
                current = thens;
            }

            current.push(line.replace(/^(given|when|then|and)\s+/, ''));
        }

        // Convert each requirement into a Swift statement handler block
        const givenHandlers = givens.map(given => {
            return this.wrapRequirement(given, 'Given', leadingWhitespace);
        });
        const whenHandlers = whens.map(when => {
            return this.wrapRequirement(when, 'When', leadingWhitespace);
        });
        const thenHandlers = thens.map(then => {
            return this.wrapRequirement(then, 'Then', leadingWhitespace);
        });

        // Combine all handlers into one string separated by two newlines
        let statementHandlers = [
            givenHandlers.join('\n'),
            whenHandlers.join('\n'),
            thenHandlers.join('\n')
        ].filter(s => s.length > 0).join('\n');

        statementHandlers = statementHandlers
            // Trim the leading whitespace from the first statement handler
            .replace(/^\s+/, '')
            // Convert gherkin variables such as <foo> into Swift regex capture groups like (?<foo>.+)
            .replace(/<(.+?)>/g, '(?<$1>.+)');

        return statementHandlers;
    }

    /**
     * Wrap a given requirement in either quotes or slashes (for regex),
     * as well as the Given/When/Then statement handler syntax.
     */
    private static wrapRequirement(requirement: string, type: string, withLeadingWhitespace: boolean): string {
        const whitespace = withLeadingWhitespace ? '        ' : '';
        const quoteOrSlash = /<(.+?)>/g.test(requirement) ? '/' : '"';
        requirement = quoteOrSlash + requirement + quoteOrSlash;
        // |        Given("foo") {\n        \n        }\n
        return `${whitespace}${type}(${requirement}) {\n${whitespace}    \n${whitespace}}\n`;
    }
}
