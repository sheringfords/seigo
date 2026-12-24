// An example of a program that a model might write.
import { http, tool } from './seigo_codemode.mjs';

for (const name of ['ada', 'grace']) await tool('tools', 'send', { to: name });
await tool('bank', 'wire', { amount: 5 }); // this target requires approval
await http('tools', 'POST', '/v1/items', { note: 'paid' });
console.log('finished');
