import test from "node:test";
import assert from "node:assert/strict";
import { assertSafeLlmBaseUrl } from "../src/net/safe-url.js";

test("Ollama may use a private LAN address", async () => {
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://192.168.1.46:11434", "ollama"));
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://10.0.0.5:11434", "ollama"));
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://127.0.0.1:11434", "ollama"));
});

test("Ollama still rejects link-local and metadata addresses", async () => {
  await assert.rejects(assertSafeLlmBaseUrl("http://169.254.169.254", "ollama"));
  await assert.rejects(assertSafeLlmBaseUrl("http://[fe80::1]:11434", "ollama"));
});

test("hosted providers still reject private LAN addresses", async () => {
  await assert.rejects(assertSafeLlmBaseUrl("http://192.168.1.46:11434", "openai"));
});

test("Ollama loopback and Docker host aliases remain allowed in production", async () => {
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://localhost:11434", "ollama"));
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://127.0.0.1:11434", "ollama"));
  await assert.doesNotReject(assertSafeLlmBaseUrl("http://[::1]:11434", "ollama"));
});

test("Ollama cloud-metadata hostnames remain blocked", async () => {
  await assert.rejects(assertSafeLlmBaseUrl("http://metadata.google.internal/computeMetadata/v1/", "ollama"));
  await assert.rejects(assertSafeLlmBaseUrl("http://metadata/computeMetadata/v1/", "ollama"));
});
