//
//  Created by Tanner Bennett on 23/10/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import { CancellationToken } from 'vscode';
import { cmd } from '../decorators/cmd-decorators';
import { Commands } from './commands-base';
import { MakeCmd } from '../cli/make';

export class ToolingCommands extends Commands {

    // Example command
    
    // @cmd('tweakstudio.make-local_ci')
    // async makeLocalCI(cancellationToken: CancellationToken) {
    //     MakeCmd.shared.oneTimeCancellationToken = cancellationToken;
    //     await MakeCmd.shared.runLocalCI();
    // }
    
    // TODO: Commands to run tests, setup python environments, etc
}
