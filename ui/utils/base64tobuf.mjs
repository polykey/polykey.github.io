/**
 * @param {string} s
 */
export function base64tobuf(s) {
  // Contains symbols with codes 0x00 to 0xFF
  const bufStr = atob(s);
  const buf = new Uint8Array([...bufStr].map((c) => c.charCodeAt(0)));

  return buf;
}

/**
 *
 * @param {Uint8Array} uint8
 */
export function bufToBase64(uint8) {
  let binary = "";
  for (let i = 0; i < uint8.length; i++) {
    binary += String.fromCharCode(uint8[i]);
  }
  return btoa(binary);
}
