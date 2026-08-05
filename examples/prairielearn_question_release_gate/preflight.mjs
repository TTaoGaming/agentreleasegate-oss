#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

const REQUIRED_FILES = ["info.json", "question.html", "server.py"];
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function uniqueSorted(values) {
  return [...new Set(values)].sort();
}

function allMatches(text, pattern) {
  return [...text.matchAll(pattern)].map((match) => match[1]);
}

function equalSets(left, right) {
  return JSON.stringify(uniqueSorted(left)) === JSON.stringify(uniqueSorted(right));
}

function tagAttributes(tag) {
  const attributes = new Map();
  for (const match of tag.matchAll(/\b([A-Za-z][A-Za-z0-9-]*)\s*=\s*(["'])(.*?)\2/gs)) {
    attributes.set(match[1].toLowerCase(), match[3]);
  }
  return attributes;
}

export function preflight(questionDirectory) {
  const root = path.resolve(questionDirectory);
  const errors = [];
  let entries = [];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch (error) {
    return {
      status: "FAIL_PREFLIGHT",
      question_dir: root,
      errors: [`directory_unreadable:${error.code ?? "unknown"}`],
    };
  }

  const observedNames = entries.map((entry) => entry.name).sort();
  for (const required of REQUIRED_FILES) {
    if (!observedNames.includes(required)) errors.push(`missing_required_file:${required}`);
  }
  for (const entry of entries) {
    if (!REQUIRED_FILES.includes(entry.name)) errors.push(`unexpected_file:${entry.name}`);
    if (!entry.isFile()) errors.push(`non_regular_file:${entry.name}`);
  }

  const requiredPresent = REQUIRED_FILES.every((name) => {
    try {
      return fs.lstatSync(path.join(root, name)).isFile();
    } catch {
      return false;
    }
  });
  if (!requiredPresent) {
    return { status: "FAIL_PREFLIGHT", question_dir: root, errors: uniqueSorted(errors) };
  }

  let info;
  try {
    info = JSON.parse(fs.readFileSync(path.join(root, "info.json"), "utf8"));
  } catch {
    errors.push("info_json_invalid");
    info = {};
  }
  if (info.type !== "v3") errors.push("info_type_not_v3");
  if (!UUID_PATTERN.test(info.uuid ?? "")) errors.push("info_uuid_invalid");
  for (const field of ["title", "topic"]) {
    if (typeof info[field] !== "string" || !info[field].trim()) errors.push(`info_${field}_missing`);
  }
  if (!Array.isArray(info.tags)) errors.push("info_tags_not_array");

  const html = fs.readFileSync(path.join(root, "question.html"), "utf8");
  const server = fs.readFileSync(path.join(root, "server.py"), "utf8");

  const unsafeElements = [...html.matchAll(/<(script|iframe|object|embed|link|meta|base|form)\b/gi)].map(
    (match) => match[1].toLowerCase(),
  );
  for (const element of uniqueSorted(unsafeElements)) errors.push(`unsafe_element:${element}`);
  if (/\bon[a-z]+\s*=/i.test(html)) errors.push("unsafe_event_handler");
  if (/\b(?:src|href)\s*=\s*["']\s*(?:https?:|\/\/|data:|javascript:)/i.test(html) || /https?:\/\//i.test(html)) {
    errors.push("unsafe_external_reference");
  }
  if (/javascript\s*:/i.test(html)) errors.push("unsafe_javascript_url");

  const mustacheParams = allMatches(html, /{{\s*params\.([A-Za-z_][A-Za-z0-9_]*)\s*}}/g);
  const generatedParams = allMatches(server, /data\["params"\]\["([A-Za-z_][A-Za-z0-9_]*)"\]\s*=/g);
  if (!equalSets(mustacheParams, generatedParams)) {
    errors.push(`params_mismatch:html=${uniqueSorted(mustacheParams).join(",")};server=${uniqueSorted(generatedParams).join(",")}`);
  }

  const inputTags = [...html.matchAll(/<pl-(?:number|integer|string)-input\b[^>]*>/gis)].map((match) => match[0]);
  if (inputTags.length === 0) errors.push("answer_input_missing");
  const answerNames = [];
  for (const tag of inputTags) {
    const attributes = tagAttributes(tag);
    const answerName = attributes.get("answers-name");
    if (!answerName) errors.push("answer_name_missing");
    else answerNames.push(answerName);
    const accessibleLabel = attributes.get("aria-label") ?? attributes.get("label");
    if (!accessibleLabel || !accessibleLabel.trim()) errors.push(`accessible_label_missing:${answerName ?? "unknown"}`);
  }
  if (new Set(answerNames).size !== answerNames.length) errors.push("answer_name_duplicate");

  const correctAnswers = allMatches(server, /data\["correct_answers"\]\["([A-Za-z_][A-Za-z0-9_]*)"\]\s*=/g);
  if (!equalSets(answerNames, correctAnswers)) {
    errors.push(`answers_mismatch:html=${uniqueSorted(answerNames).join(",")};server=${uniqueSorted(correctAnswers).join(",")}`);
  }

  return {
    status: errors.length === 0 ? "PASS_LOCAL_PREFLIGHT" : "FAIL_PREFLIGHT",
    question_dir: root,
    errors: uniqueSorted(errors),
    observed: {
      files: observedNames,
      mustache_params: uniqueSorted(mustacheParams),
      generated_params: uniqueSorted(generatedParams),
      answer_names: uniqueSorted(answerNames),
      correct_answers: uniqueSorted(correctAnswers),
    },
  };
}

function main() {
  if (process.argv.length !== 3) {
    console.error("usage: node preflight.mjs <question-directory>");
    return 64;
  }
  const result = preflight(process.argv[2]);
  console.log(JSON.stringify(result, null, 2));
  return result.status === "PASS_LOCAL_PREFLIGHT" ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main();
}
