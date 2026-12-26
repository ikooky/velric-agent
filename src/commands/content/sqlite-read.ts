import { command } from "../../cli/shared.js";

export default command({ usage: "sqlite-read <file.db> <outdir>", desc: "SQLite leak reader", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [f, dir] = positional as [string, string, ...string[]];

const { readSqlite } = await import("../../domain/sqliteRead.js");
out(await readSqlite({ file: f, outputRoot: dir }));
return 0;
} });
