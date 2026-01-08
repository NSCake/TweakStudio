//
//  strings.ts
//  Tweak Studio
//  
//  Created by Tanner Bennett on 2021-03-06
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

import { String } from '../api/model';
import { Status } from '../status';
import BaseProvider from './base-provider';
import APIClient from '../api/client';

export class StringsProvider extends BaseProvider<String> {
    protected contentKind = 'strings';
    public client?: APIClient;
    protected reloadData = () => this.client?.listStrings() ?? [];
}
