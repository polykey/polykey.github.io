import { h, Component, render } from "preact";
import htm from "htm";

// Initialize htm with Preact
// Need to cast because ts expect it to be a .default while in runtime is it not
export const html = /** @type {(typeof htm)['default']}} */ (/** @type {unknown} */ (htm)).bind(h);
