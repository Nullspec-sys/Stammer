import { cp, copyFile, mkdir, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url));
const dist = resolve(root, "dist");

await rm(resolve(root, "assets"), { recursive: true, force: true });
await mkdir(resolve(root, "assets"), { recursive: true });
await cp(resolve(dist, "assets"), resolve(root, "assets"), { recursive: true });
await copyFile(resolve(dist, "index.html"), resolve(root, "index.html"));
await copyFile(resolve(dist, "favicon.svg"), resolve(root, "favicon.svg"));

console.log("Synchronized the branch-deployable site at repository root.");
