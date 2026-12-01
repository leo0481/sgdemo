import { test } from "node:test";
import assert from "node:assert/strict";
import { greet } from "../src/index.js";

test("greets the world by default", () => {
  assert.equal(greet(), "hello, world");
});

test("greets by name", () => {
  assert.equal(greet("acme"), "hello, acme");
});
