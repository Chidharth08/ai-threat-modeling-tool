import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";

import App from "./App";

test("shows project creation and every supported input type", () => {
  const markup = renderToStaticMarkup(<App />);
  assert.match(markup, /Threat Modeling Workspace/i);
  assert.match(markup, /Create project/i);
  assert.match(markup, /PDF, DOCX, Markdown, text, PNG, and JPEG/i);
});
