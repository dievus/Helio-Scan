import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { config, reviewDir } from "../config.js";

const execFileAsync = promisify(execFile);
const ACTIONS = new Set(["dotnet", "flutter", "hermes", "unity", "cordova", "native"]);

function reviewPackagePath(review) {
  const base = reviewDir(review.id);
  const candidates = [
    review.upload_path,
    "upload.zip",
    "_base.apk",
    "upload.apk",
  ].filter(Boolean);
  for (const candidate of candidates) {
    const file = path.join(base, candidate);
    if (fs.existsSync(file)) return file;
  }
  return null;
}

export async function runFrameworkExtract({ review, action, timeoutMs = 300000 }) {
  const normalized = String(action || "").toLowerCase();
  if (!ACTIONS.has(normalized)) {
    throw Object.assign(new Error("Unsupported framework action."), { status: 400 });
  }
  const packagePath = reviewPackagePath(review);
  if (!packagePath) {
    throw Object.assign(new Error("The uploaded package is no longer available."), { status: 409 });
  }
  const outputDir = path.join(reviewDir(review.id), "framework", normalized);
  fs.mkdirSync(outputDir, { recursive: true });
  const script = path.join(config.reviewKitDir, "scripts", "framework-extract.py");
  const { stdout, stderr } = await execFileAsync(config.apkPythonBin, [script, packagePath, normalized, outputDir], {
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env },
  });
  let payload;
  try {
    payload = JSON.parse(stdout);
  } catch {
    throw new Error(`Framework extraction returned invalid JSON${stderr ? `: ${String(stderr).slice(-400)}` : "."}`);
  }
  if (payload?.error) throw new Error(payload.error);
  // The extractor writes under outputDir/<folder>/..., where the folder is the
  // action name except for .NET assemblies (`assemblies`). Artifact paths are
  // relative to that folder, but the download route resolves from
  // reviewDir/framework. Normalize every artifact to a path relative to that
  // root so the card link matches the file that was actually written.
  const frameworkRoot = path.join(reviewDir(review.id), "framework");
  const artifactFolder = normalized === "dotnet" ? "assemblies" : normalized;
  const artifacts = (Array.isArray(payload.artifacts) ? payload.artifacts : []).map((artifact) => {
    const relative = String(artifact?.path || "").replace(/\\/g, "/");
    if (!relative) return artifact;
    const candidates = [
      path.join(outputDir, relative),
      path.join(outputDir, artifactFolder, relative),
    ];
    const found = candidates.find((candidate) => fs.existsSync(candidate) && fs.statSync(candidate).isFile());
    if (!found) return artifact;
    return {
      ...artifact,
      path: path.relative(frameworkRoot, found).split(path.sep).join("/"),
    };
  });
  return {
    ...payload,
    artifacts,
    action: normalized,
    output_dir: path.relative(reviewDir(review.id), outputDir).split(path.sep).join("/"),
  };
}

export function frameworkArtifactPath(review, relative) {
  const root = path.resolve(reviewDir(review.id), "framework");
  const file = path.resolve(root, String(relative || ""));
  if (!file.startsWith(`${root}${path.sep}`) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    throw Object.assign(new Error("Framework artifact not found."), { status: 404 });
  }
  return file;
}
