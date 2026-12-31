/** Some browsers read a downloaded file's address after the click returns, so keep it this long. */
const KEEP_FILE_MS = 60_000;

/** Hands a file to the browser to download. */
export function saveFile(file: Blob, filename: string) {
  const address = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = address;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(address), KEEP_FILE_MS);
}
