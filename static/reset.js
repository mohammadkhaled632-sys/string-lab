"use strict";
const field = document.getElementById("reset-token");
const fragment = location.hash.slice(1);
if (/^[A-Za-z0-9_-]{43}$/.test(fragment)) {
  field.value = fragment;
  history.replaceState(null, "", location.pathname + location.search);
}
const languageLink = document.querySelector(".account-header nav a");
languageLink.addEventListener("click", () => {
  if (field.value) languageLink.hash = field.value;
});
