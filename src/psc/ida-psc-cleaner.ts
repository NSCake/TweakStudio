//
//  ida-psc-cleaner.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2021-06-11
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

function CleanIDAPseudocode(code: string): string {
    return code
        .replace(/CFSTR\(("[^"]*")\)/g, '@$1') // NSString literals
        .replace(/= \((.+)\)(?!;)/g, '= ') // Assignment casts
        .replace(/\((?:unsigned )?(?:void|char|__int\d\d?)( \*)?\)([^\s])/g, '$2') // Other casts
        .replace(/&OBJC_CLASS___(\w+)/g, '$1') // Class-refs to class names
        .replace(/objc_alloc\(\s*(\w+),\s*"([\w:]+)"\)/g, '[$1 alloc]') // [x alloc]
        .replace(/objc_msgSend\((\w+), "([\w:]+)"\)/g, '[$1 $2]') // 0 arg method calls
        // 1+ arg method calls     $1 class  $2 method   $3 ws $4 '  '   $5 args
        .replace(/objc_msgSend\(\s*(\w+),\s*"([\w:]+)", ?(?:(\n\s+)(  ))?([^;]+\s*)+\)/g, '[$1 $2]($3$4$5$3)')
        .replace(/(?:\(\w+ \*\))?objc_retainAutoreleasedReturnValue\((.+)\)/g, '[$1 retain]') // [x retain]
        .replace(/objc_retain\((@".*)\)/g, '$1') // Retaining constant strings
        .replace(/objc_retain\((.+)\)/g, '[$1 retain]') // Another [x retain]
        .replace(/(\w+) = objc_retainAutorelease\((\w+)\)/g, '$1 = $2') // Autorelease
        .replace(/objc_release\((\w+)\)/g, '[$1 release]') // Release
        .replace(/(\s+)(\w+) = (.+);\s+(\w+) = \[\2 retain\];/g, '$1$2 = $4 = $3;') // Variable weirdness
        .replace(/return objc_storeStrong\(&(\w+), 0LL\)/g, 'return 0') // return 0
        .replace(/return objc_autoreleaseReturnValue\((.+)\)/g, 'return $1') // return x
        .replace(/\n\s+objc_storeStrong\(&(\w+), 0LL\);/g, '') // Remove `x = nil;`
        .replace(/objc_storeStrong\(&(\w+), (\w+)\)/g, '$1 = $2') // x = y
        .replace(/ & 1/g, '') // if ( x & 1 ) -> if ( x )
        .replace(/\[(\w+) (objectAtIndexedSubscript:)\]\((.+)\);/g, '$1[$3]; // $2') // Subscripting
        .replace(/\[NSArray arrayWithObjects:count:\]\(&(\w+), 1(, .+\)?)/g, '@[$1]') // Single obj array
        .replace(/(\d+)LL/g, '$1') // 5LL -> 5
        .replace(/\[([^ ]+) (count|length)\]/g, '$1.$2') // [x.y.z count/length] -> x.y.z.count/length

        // NSParameterAssert(x)
        .replace(
            // if ( ! condition ) { x = y = NSAssertionHandler.currentHandler; [y handleFailure... @"condition"]; [y release]; }
            /if \( !(.+) \)\s+\{\s+.+ = \[NSAss.+ cu.+\];\s+\[\w+ handleF.+(\s+.+,)+\s+@"Invalid parameter.+,\s+@"([^"]+)"\s*\);\s+\[\w+ release\];\s+\}/,
            'NSParameterAssert($1);'
        )
        // disabled bc VS Code auto-detects 2 spaces first and this doesn't change it
        // .replace(/  /g, '    ') // 4 spaces
}

export default CleanIDAPseudocode;
