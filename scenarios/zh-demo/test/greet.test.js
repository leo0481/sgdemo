import assert from "node:assert/strict";
import { test } from "node:test";
import { greet } from "../greet.js";

test("没有提供姓名时向世界问好", () => {
  assert.equal(greet(), "早上好，世界！");
});

test("使用访客的姓名", () => {
  assert.equal(greet("小明"), "早上好，小明！");
});
