//
//  Created by Tanner Bennett on 29/09/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

export type FlowStep = () => Promise<void>;

/** A flow is a series of steps the user is taken through in order to complete some task. */
export abstract class Flow {

    protected abstract title: string
    protected abstract steps: FlowStep[];
    protected currentStep = 0;

    /** Whether the flow has run each step. */
    protected get done(): boolean {
        return this.currentStep >= this.steps.length;
    }

    /** Runs a specific step in the flow. */
    protected async runStep(step: number) {
        await this.steps[step]();
    }

    /** Sets the current step to the last step +1, ending the flow. */
    protected abort() {
        this.currentStep = this.steps.length;
    }

    /** Starts the flow and follows each step as directed until the flow is done. */
    async start() {
        while (!this.done) {
            await this.startNextStep();
        }
    }

    private async startNextStep() {
        if (this.currentStep < this.steps.length) {
            await this.steps[this.currentStep]();
            this.currentStep++;
        }
    }

    /** Throws an error to exit the flow if the given arg is falsy. */
    protected abortUnless(condition: any): asserts condition {
        if (!condition) {
            throw new Error('Flow aborted');
        }
    }
}
