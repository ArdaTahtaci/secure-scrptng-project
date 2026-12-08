// Help-center widget: opens the article named in the URL fragment, e.g. /help#topic=Billing
document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const topic = params.get("topic") || "Getting started";

  const header = document.getElementById("help-header");
  header.innerHTML = `<h2>Help: ${topic}</h2><p>Loading articles...</p>`;

  fetch("/api/help/articles?topic=" + encodeURIComponent(topic))
    .then((r) => r.json())
    .then((articles) => {
      const list = document.getElementById("help-list");
      list.textContent = "";
      for (const a of articles) {
        const li = document.createElement("li");
        li.textContent = a.title;
        list.appendChild(li);
      }
    });
});
