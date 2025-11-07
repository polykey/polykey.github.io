import { h, Component, render } from "preact";
import { html } from "./htm.mjs";
import { App } from "./app.mjs";

render(html`<${App} />`, document.body);
