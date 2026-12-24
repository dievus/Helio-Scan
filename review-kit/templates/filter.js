(function () {
  var buttons = Array.prototype.slice.call(document.querySelectorAll("[data-filter]"));
  var cards = Array.prototype.slice.call(document.querySelectorAll("article.finding"));
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr.finding-row"));
  var count = document.getElementById("visible-count");
  if (!buttons.length) return;

  function apply(filter) {
    var shown = 0;
    cards.forEach(function (card) {
      var show = filter === "all" || card.getAttribute("data-severity") === filter;
      card.hidden = !show;
      if (show) shown += 1;
    });
    rows.forEach(function (row) {
      var show = filter === "all" || row.getAttribute("data-severity") === filter;
      row.hidden = !show;
    });
    if (count) count.textContent = String(shown);
    buttons.forEach(function (button) {
      var active = button.getAttribute("data-filter") === filter;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  buttons.forEach(function (button) {
    button.addEventListener("click", function () {
      apply(button.getAttribute("data-filter"));
      var target = document.getElementById("findings");
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  var copyButtons = Array.prototype.slice.call(document.querySelectorAll("[data-copy]"));
  copyButtons.forEach(function (button) {
    button.addEventListener("click", function () {
      var wrapper = button.closest ? button.closest(".code-wrap") : null;
      var pre = wrapper ? wrapper.querySelector("pre") : null;
      if (!pre) return;
      var text = pre.textContent || "";
      function done() {
        button.textContent = "Copied";
        setTimeout(function () { button.textContent = "Copy"; }, 1500);
      }
      function fallback() {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.left = "-9999px";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (error) { /* ignore */ }
        document.body.removeChild(area);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(fallback);
      } else {
        fallback();
      }
    });
  });

  apply("all");
}());
