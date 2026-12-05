// Dumps linejs's runtime Thrift schema (packages/types/thrift.ts) to JSON so
// that `linejs-codegen` can generate the Rust types from it.
//
// Usage (Node 22.18+ / 24+, which strip TypeScript types natively):
//   node scripts/dump-schema.mjs ../linejs/packages/types/thrift.ts > schema/linejs-thrift.json
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const input = process.argv[2];
if (!input) {
	console.error("usage: node scripts/dump-schema.mjs <path/to/packages/types/thrift.ts>");
	process.exit(1);
}
const { Thrift } = await import(pathToFileURL(resolve(input)).href);

const enums = {};
const structs = {};
for (const [name, def] of Object.entries(Thrift)) {
	if (Array.isArray(def)) {
		structs[name] = def;
	} else {
		enums[name] = Object.entries(def)
			.map(([value, variant]) => [Number(value), variant])
			.sort((a, b) => a[0] - b[0]);
	}
}
process.stdout.write(JSON.stringify({ enums, structs }, null, "\t") + "\n");
