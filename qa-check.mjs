// Validate the inline JavaScript in both pages served by the app.
import fs from 'node:fs';
import vm from 'node:vm';
const scripts = /<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;
let checked = 0, failed = 0;
for (const filename of ['index.html', 'landing.html']) {
  const html = fs.readFileSync(new URL(filename, import.meta.url), 'utf8');
  for (const match of html.matchAll(scripts)) {
    checked++;
    const lineOffset = html.slice(0, match.index).split('\n').length - 1;
    try { new vm.Script(match[1], { filename, lineOffset }); }
    catch (error) {
      failed++;
      console.error(error.stack);
    }
  }
}
console.log(`scripts: ${checked}, failing: ${failed}`);
if (failed) process.exitCode = 1;
