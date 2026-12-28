/**
 * The "open your file" box on the guide pages: pick or drop, then continue in the workbench.
 */

import { handOverFiles } from "./handover.js";

const box = document.getElementById("open-file-box");
const input = document.getElementById("open-file-input");
const status = document.getElementById("open-file-status");

async function go(files) {
  if (!files?.length) return;
  status.textContent = `Opening ${[...files].map((f) => f.name).join(" and ")}…`;
  try {
    await handOverFiles(files);
    window.location.href = "../";
  } catch {
    status.textContent = "This browser blocks local storage, so open the file from the workbench: Load Local File, top right.";
  }
}

input.addEventListener("change", () => go(input.files));
for (const type of ["dragover", "dragenter"]) {
  window.addEventListener(type, (e) => {
    e.preventDefault();
    box.classList.add("is-over");
  });
}
window.addEventListener("dragleave", (e) => {
  if (!e.relatedTarget) box.classList.remove("is-over");
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  box.classList.remove("is-over");
  go(e.dataTransfer?.files);
});
