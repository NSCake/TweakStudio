//
//  fixture.m
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-10
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  A tiny program for the IDA proxy tests to analyze, with functions,
//  calls (including variadic ones), selectors, strings and globals.
//

#import <Foundation/Foundation.h>
#include <stdio.h>

int g_counter = 7;
const char *g_greeting = "Hello, fixture!";

__attribute__((noinline))
int report(const char *label, const char *detail, int first, int second, int third) {
    return printf("%s: %s (%d, %d, %d)\n", label, detail, first, second, third);
}

@interface TSFixture : NSObject
@property (nonatomic, copy) NSString *title;
- (int)addNumber:(int)a to:(int)b;
@end

@implementation TSFixture
- (int)addNumber:(int)a to:(int)b {
    int sum = a + b;
    if (sum > 100) {
        NSLog(@"Big sum: %d", sum);
        g_counter += sum;
    } else {
        puts("small sum");
        g_counter -= 1;
    }
    return sum;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        TSFixture *fixture = [TSFixture new];
        fixture.title = @"Fixture title";
        int total = [fixture addNumber:argc to:42];
        // Long enough that Hex-Rays puts each argument on its own line
        report("A label that is long enough to make Hex-Rays wrap the call", "and a detail that is long too",
               total, g_counter, argc);
        NSLog(@"Done: %@ %d %s", fixture.title, total, g_greeting);
        printf("Tabs\tand\nnewlines caf\xc3\xa9\n");
    }
    return 0;
}
