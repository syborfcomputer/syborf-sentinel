document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("menu-toggle");
  const nav = document.getElementById("nav-links");
  if (btn && nav) {
    btn.addEventListener("click", () => nav.classList.toggle("open"));
  }
});
