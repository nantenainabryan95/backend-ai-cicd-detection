import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";

// Utilise le compilateur déjà présent, y compris sur les distributions Node
// qui désactivent la prise en charge native des fichiers TypeScript.
const source = readFileSync(new URL("../src/ui.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
});
const { latestBuildOf } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

test("un build corrigé sans finding reste le dernier build", () => {
  assert.equal(latestBuildOf([{ jenkins_build_number: 10 }], [{ build_number: 11, passed: true }]), 11);
});

test("un projet sans finding peut avoir un historique de builds", () => {
  assert.equal(latestBuildOf([], [{ build_number: 2 }]), 2);
});

test("un scan plus récent que l'historique enregistré reste visible", () => {
  assert.equal(latestBuildOf([{ jenkins_build_number: 12 }], [{ build_number: 11 }]), 12);
});

test("aucun build signifie null", () => {
  assert.equal(latestBuildOf([{ jenkins_build_number: null }]), null);
});
