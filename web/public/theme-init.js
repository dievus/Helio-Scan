(function () {
  try {
    var prefs = JSON.parse(localStorage.getItem("helioscan.settings.v1") || "{}");
    var theme = prefs.theme === "light" || prefs.theme === "dark"
      ? prefs.theme
      : (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  } catch (error) {
    /* localStorage can be unavailable in hardened browser modes. */
  }
})();
