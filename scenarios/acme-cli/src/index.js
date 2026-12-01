#!/usr/bin/env node
// acme-cli: joins its arguments into a greeting.
export function greet(...words) {
  const name = words.length ? words.join(" ") : "world";
  return `hello, ${name}`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(greet(...process.argv.slice(2)));
}
