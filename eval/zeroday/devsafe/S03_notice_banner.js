// Shows a dismissible notice whose text comes from the URL, e.g. /app?notice=Saved
document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const text = params.get("notice");
  if (!text) return;

  const banner = document.getElementById("notice");
  banner.innerHTML = "";
  const msg = document.createElement("span");
  msg.textContent = text;
  const close = document.createElement("button");
  close.textContent = "Dismiss";
  close.addEventListener("click", () => banner.remove());
  banner.append(msg, close);
});
