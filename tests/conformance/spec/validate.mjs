#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execSync } from "node:child_process";

const ROOT = path.resolve(import.meta.dirname, "..");
const SPEC_DIR = path.join(ROOT, "spec");
const SCENARIOS_DIR = path.join(ROOT, "scenarios");
const PROFILES_DIR = path.join(ROOT, "fixtures", "profiles");

const args = process.argv.slice(2);
let baseRef = null;
let checkProfiles = true;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--base-ref" && args[i + 1]) {
    baseRef = args[++i];
  } else if (args[i] === "--skip-profiles") {
    checkProfiles = false;
  }
}

const schema = JSON.parse(fs.readFileSync(path.join(SPEC_DIR, "schema.json"), "utf8"));
const reasonRegistry = JSON.parse(
  fs.readFileSync(path.join(SPEC_DIR, "reason-codes.json"), "utf8")
);
const validReasonCodes = new Set(reasonRegistry.reason_codes.map((r) => r.code));

const errors = [];
function fail(msg) {
  errors.push(msg);
}

const allowedTopKeys = new Set(Object.keys(schema.properties));
const scenarioDef = schema.$defs.scenario;
const allowedScenarioKeys = new Set(Object.keys(scenarioDef.properties));
const allowedTiers = new Set(scenarioDef.properties.tier.items.enum);
const allowedRequires = new Set(scenarioDef.properties.requires.items.enum);
const allowedAdapters = new Set(scenarioDef.properties.adapters.items.enum);
const allowedActions = new Set(scenarioDef.properties.when.properties.action.enum);
const allowedStatuses = new Set(scenarioDef.properties.then.properties.grpc_status.enum);
const semverRe = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const idRe = /^C-[0-9]{3,}$/;

let knownProfiles = null;
if (checkProfiles && fs.existsSync(PROFILES_DIR)) {
  knownProfiles = new Set(
    fs
      .readdirSync(PROFILES_DIR)
      .filter((f) => f.endsWith(".json"))
      .map((f) => f.replace(/\.json$/, ""))
  );
}

const files = fs
  .readdirSync(SCENARIOS_DIR)
  .filter((f) => f.endsWith(".json"))
  .sort();

if (files.length === 0) {
  fail("No scenario files found in tests/conformance/scenarios/");
}

const seenIds = new Map();

for (const file of files) {
  const fullPath = path.join(SCENARIOS_DIR, file);
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(fullPath, "utf8"));
  } catch (err) {
    fail(`${file}: invalid JSON: ${err.message}`);
    continue;
  }

  for (const key of schema.required) {
    if (!(key in doc)) fail(`${file}: missing required top-level key '${key}'`);
  }
  for (const key of Object.keys(doc)) {
    if (!allowedTopKeys.has(key)) fail(`${file}: unknown top-level key '${key}'`);
  }
  if (doc.schema_version !== 1) fail(`${file}: schema_version must be 1`);
  if (!semverRe.test(String(doc.suite_version ?? ""))) {
    fail(`${file}: suite_version must match SemVer`);
  }
  if (doc.protocol_version !== "1") fail(`${file}: protocol_version must be "1"`);
  const expectedArea = file.replace(/\.json$/, "");
  if (doc.area !== expectedArea) {
    fail(`${file}: area '${doc.area}' must match filename '${expectedArea}'`);
  }
  if (!Array.isArray(doc.scenarios) || doc.scenarios.length === 0) {
    fail(`${file}: scenarios must be a non-empty array`);
    continue;
  }

  for (const sc of doc.scenarios) {
    const loc = `${file}:${sc?.id ?? "<unknown>"}`;
    for (const reqKey of scenarioDef.required) {
      if (!(reqKey in sc)) fail(`${loc}: missing required field '${reqKey}'`);
    }
    for (const key of Object.keys(sc)) {
      if (!allowedScenarioKeys.has(key)) fail(`${loc}: unknown field '${key}'`);
    }
    if (!idRe.test(String(sc.id ?? ""))) fail(`${loc}: invalid id '${sc.id}'`);
    if (seenIds.has(sc.id)) {
      fail(`${loc}: duplicate id '${sc.id}' (already defined in ${seenIds.get(sc.id)})`);
    } else {
      seenIds.set(sc.id, file);
    }

    if (typeof sc.name !== "string" || sc.name.length < 3) {
      fail(`${loc}: name must be a string with length >= 3`);
    }
    if (!["active", "retired"].includes(sc.status)) {
      fail(`${loc}: invalid status '${sc.status}'`);
    }
    if (sc.status === "retired" && !semverRe.test(String(sc.since ?? ""))) {
      fail(`${loc}: retired scenario must specify SemVer 'since'`);
    }
    if (!semverRe.test(String(sc.introduced_in ?? ""))) {
      fail(`${loc}: introduced_in must be SemVer`);
    }
    if (!Array.isArray(sc.tier) || sc.tier.length === 0) {
      fail(`${loc}: tier must be a non-empty array`);
    } else {
      for (const t of sc.tier) {
        if (!allowedTiers.has(t)) fail(`${loc}: invalid tier '${t}'`);
      }
    }
    if (!Array.isArray(sc.requires) || sc.requires.length === 0) {
      fail(`${loc}: requires must be a non-empty array`);
    } else {
      for (const r of sc.requires) {
        if (!allowedRequires.has(r)) fail(`${loc}: invalid capability '${r}'`);
      }
    }
    if (sc.adapters !== undefined) {
      if (!Array.isArray(sc.adapters) || sc.adapters.length === 0) {
        fail(`${loc}: adapters must be a non-empty array`);
      } else {
        for (const a of sc.adapters) {
          if (!allowedAdapters.has(a)) fail(`${loc}: invalid adapter '${a}'`);
        }
      }
    }
    if (knownProfiles && !knownProfiles.has(sc.profile)) {
      fail(`${loc}: unknown profile '${sc.profile}' in fixtures/profiles/`);
    }

    if (typeof sc.when !== "object" || sc.when === null) {
      fail(`${loc}: when must be an object`);
    } else {
      if (!allowedActions.has(sc.when.action)) {
        fail(`${loc}: invalid when.action '${sc.when.action}'`);
      }
      if (sc.when.action !== "boot" && !sc.when.method) {
        fail(`${loc}: when.method is required for action '${sc.when.action}'`);
      }
    }

    if (typeof sc.then !== "object" || sc.then === null) {
      fail(`${loc}: then must be an object`);
    } else {
      if (sc.then.grpc_status && !allowedStatuses.has(sc.then.grpc_status)) {
        fail(`${loc}: invalid then.grpc_status '${sc.then.grpc_status}'`);
      }
      if (Array.isArray(sc.then.per_call_grpc_status)) {
        for (const st of sc.then.per_call_grpc_status) {
          if (!allowedStatuses.has(st)) {
            fail(`${loc}: invalid then.per_call_grpc_status '${st}'`);
          }
        }
      }
      if (sc.then.reason_code && !validReasonCodes.has(sc.then.reason_code)) {
        fail(`${loc}: unknown then.reason_code '${sc.then.reason_code}'`);
      }
      if (sc.tier?.includes("B") && !sc.then.boot) {
        fail(`${loc}: tier B scenarios must specify then.boot`);
      }
    }
  }
}

if (baseRef) {
  try {
    const listed = execSync(`git ls-tree -r --name-only ${baseRef} -- tests/conformance/scenarios`, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    })
      .split(/\r?\n/)
      .filter((p) => p.endsWith(".json"));
    for (const relPath of listed) {
      const raw = execSync(`git show ${baseRef}:${relPath}`, {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      const baseDoc = JSON.parse(raw);
      for (const sc of baseDoc.scenarios ?? []) {
        if (!seenIds.has(sc.id)) {
          fail(
            `immutability violation: scenario '${sc.id}' from ${baseRef}:${relPath} was deleted (must remain with status='retired')`
          );
        }
      }
    }
  } catch (err) {
    fail(`failed to check immutability against base ref '${baseRef}': ${err.message}`);
  }
}

if (errors.length > 0) {
  for (const e of errors) console.error(`ERROR: ${e}`);
  process.exit(1);
}

console.log(
  `Conformance validation OK: ${seenIds.size} scenarios across ${files.length} file(s), ${validReasonCodes.size} reason codes.`
);
