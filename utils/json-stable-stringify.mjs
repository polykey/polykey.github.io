/**
 * @param {any} obj
 * @returns {string}
 */
export function jsonStableStringify(obj) {
  if (
    typeof obj === "boolean" ||
    typeof obj === "number" ||
    typeof obj === "string" ||
    obj === null
  ) {
    return JSON.stringify(obj);
  }
  if (obj === undefined) {
    // That is how JSON.stringify handles undefined in arrays for example
    return JSON.stringify(null);
  }
  if (typeof obj !== "object") {
    throw new Error("Invalid input, expected object");
  }
  if (Array.isArray(obj)) {
    return "[" + obj.map((item) => jsonStableStringify(item)).join(",") + "]";
  }

  const keys = Object.keys(obj)
    .sort()
    .filter((k) => obj[k] !== undefined);
  const keyValuePairs = keys.map(
    (key) => JSON.stringify(key) + ":" + jsonStableStringify(obj[key]),
  );
  return "{" + keyValuePairs.join(",") + "}";
}
