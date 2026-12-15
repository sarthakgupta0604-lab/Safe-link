(() => {
  "use strict";
  let theme = "dark";
  try { if (localStorage.getItem("safelink-theme") === "light") theme = "light"; } catch {}
  document.documentElement.dataset.theme = theme;
})();
