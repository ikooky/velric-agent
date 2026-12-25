import { writeFile, readFile, mkdir, rename } from "node:fs/promises";
import { join } from "node:path";


export interface Checkpoint {
  /** Seed the checkpoint was written for — a different seed invalidates it
   *  (stale stage artifacts from a previous target must not be resumed). */
  seed?: string;
  readonly stages: Record<string, { status: string; at: string }>;
}

export const readCheckpoint = async (outputRoot: string, seed?: string): Promise<Checkpoint> => {
  try {
    const cp = JSON.parse(await readFile(join(outputRoot, "checkpoint.json"), "utf8")) as Checkpoint;
    if (seed !== undefined && cp.seed !== undefined && cp.seed !== seed) return { stages: {} };
    return cp;
  } catch {
    return { stages: {} };
  }
};

export const writeStageDone = async (
  outputRoot: string,
  stage: string,
  seed?: string,
): Promise<void> => {
  const cp = await readCheckpoint(outputRoot, seed);
  if (seed !== undefined) (cp as { seed?: string }).seed = seed;
  cp.stages[stage] = { status: "ok", at: new Date().toISOString() };
  await mkdir(outputRoot, { recursive: true });
  // Atomic write: a crash mid-write must not corrupt the resume checkpoint.
  const tmp = join(outputRoot, `checkpoint.json.${process.pid}.tmp`);
  await writeFile(tmp, JSON.stringify(cp, null, 2));
  await rename(tmp, join(outputRoot, "checkpoint.json"));
};
