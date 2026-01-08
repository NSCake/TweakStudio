//
//  hooks.ts
//  Tweak Studio
//  
//  Created by Tanner Bennett on 2021-03-06
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

import { Procedure } from '../api/model';
import { Status } from '../status';
import BaseProvider from './base-provider';
import APIClient from '../api/client';

export class HooksProvider extends BaseProvider<Procedure> {
    protected contentKind = 'hooks';
    public client?: APIClient;
    protected reloadData = () => this.client?.listProcedures() ?? [];
}
