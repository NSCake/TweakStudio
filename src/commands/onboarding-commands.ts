//
//  Created by Tanner Bennett on 28/07/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import { cmd } from '../decorators/cmd-decorators';
import { Commands } from './commands-base';
import { JFrogFlow } from '../flows/jfrog-flow';

export class OnboardingCommands extends Commands {

    // TODO: Add more onboarding commands

    @cmd('tweakstudio.jfrog-setup')
    async setupJFrog() {
        await new JFrogFlow().start();
    }
}
