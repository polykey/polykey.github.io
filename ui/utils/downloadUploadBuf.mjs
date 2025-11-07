/**
 *
 * @param {Uint8Array<ArrayBuffer>} buf
 * @param {string} fname
 */
export function downloadBuf(buf, fname) {
  const blob = new Blob([buf]);
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.style.display = "none";
  document.body.appendChild(link);
  link.href = URL.createObjectURL(blob);
  link.download = fname;
  link.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 10);
}

/**
 *
 * @returns { Promise<File> }
 */
export function pickFile(accept = ".bin") {
  // showOpenFilePicker
  return new Promise((resolve, reject) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = accept;
    input.onchange = (e) => {
      const file = input.files ? input.files[0] : null;
      if (!file) {
        reject("No file selected");
        return;
      }
      resolve(file);
    };
    input.click();
  });
}
