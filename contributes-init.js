//
//  contributes-init.js
//  Tweak Studio
//
//  Created by Tanner Bennett on 2024-02-12
//

const fs = require('fs');

const commandsPath = './commands.jsonc';
const packageJsonPath = './package.json';

// Ensure both files exist or abort
if (!fs.existsSync(commandsPath)) {
    console.error('🔴 Error: commands.json not found');
    process.exit(1);
}

if (!fs.existsSync(packageJsonPath)) {
    console.error('🔴 Error: package.json not found');
    process.exit(1);
}

// Read commands.jsonc and remove comments with strip-json-comments
const commandsJsonc = fs.readFileSync(commandsPath, 'utf8');
const commandsJson = require('strip-json-comments')(commandsJsonc);
const commands = JSON.parse(commandsJson);

// Make sure commandsJson is an array
if (!Array.isArray(commands)) {
    console.error('🔴 Error parsing commands.jsonc: expected an array');
    console.log(commands);
    process.exit(1);
}

// Read package.json
const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));

// Ensure contributes.commands exists
packageJson.contributes = packageJson.contributes || {};
packageJson.contributes.commands = packageJson.contributes.commands || [];

// Only update package.json if the commands have changed
if (JSON.stringify(packageJson.contributes.commands) !== JSON.stringify(commands)) {
    // Update package.json's contributes.commands with commands.jsonc
    packageJson.contributes.commands = commands;
    // Write updated package.json to disk
    fs.writeFileSync(packageJsonPath, `${JSON.stringify(packageJson, null, 4)}\n`, 'utf8');
    console.log('📦 Updated package.json:contributes with commands.jsonc');
} else {
    console.log('📦 package.json:contributes already up to date');
}
