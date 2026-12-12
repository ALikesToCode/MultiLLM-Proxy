import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// CI exercises npm's install on Node 22 and the frozen pnpm build on Node 24.
// Resolve from Wrangler so nested installs and pnpm's symlinks follow the CLI's own dependencies.
test("the deployment build uses the Worker toolchain tested by npm", () => {
  const { packages } = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  const manifest = realpathSync(new URL("../node_modules/wrangler/package.json", import.meta.url));
  const fromWrangler = createRequire(manifest);
  assert.equal(fromWrangler(manifest).version, packages["node_modules/wrangler"].version, "wrangler");
  for (const name of ["miniflare", "workerd", "esbuild"]) {
    const path = `node_modules/${name}`;
    const expected = packages[`node_modules/wrangler/${path}`] ?? packages[path];
    assert.equal(fromWrangler(`${name}/package.json`).version, expected.version, name);
  }
});
