// hafleet portal: small progressive enhancements. Every page works without
// this file; it remembers filters, copies text, switches tabs and waits
// for a new agent to enrol.
(function () {
  "use strict";

  function store(key, value) {
    try {
      if (value === undefined) return localStorage.getItem(key);
      if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value);
    } catch (e) { return null; }
    return null;
  }

  // Filters are query parameters. Remember them per page and restore them
  // when the page is opened without any.
  var page = document.body.getAttribute("data-prefs");
  if (page) {
    var key = "hafleet.prefs." + page;
    if (location.search.length > 1) {
      store(key, location.search);
    } else {
      var saved = store(key);
      if (saved && saved.charAt(0) === "?") {
        location.replace(location.pathname + saved);
        return;
      }
    }
  }

  // Selects that filter submit their form at once.
  document.querySelectorAll("select[data-autosubmit]").forEach(function (sel) {
    sel.addEventListener("change", function () { sel.form.submit(); });
  });
  document.querySelectorAll("[data-js-hide]").forEach(function (el) { el.hidden = true; });

  // Copy buttons: data-copy holds the id of the element to copy.
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = document.getElementById(btn.getAttribute("data-copy"));
      if (!el) return;
      var text = el.innerText.trim();
      var done = function () {
        var label = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = label; }, 1500);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done);
      } else {
        var r = document.createRange();
        r.selectNodeContents(el);
        var s = window.getSelection();
        s.removeAllRanges();
        s.addRange(r);
        try { document.execCommand("copy"); done(); } catch (e) { /* selected for manual copy */ }
      }
    });
  });

  // Tabs: buttons with aria-controls; the choice is remembered.
  document.querySelectorAll("[role=tablist]").forEach(function (list) {
    var tabs = list.querySelectorAll("[role=tab]");
    var remember = list.getAttribute("data-remember");
    function select(tab) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", on ? "true" : "false");
        var panel = document.getElementById(t.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      });
      if (remember) store("hafleet." + remember, tab.id);
    }
    tabs.forEach(function (t) { t.addEventListener("click", function () { select(t); }); });
    var saved = remember && store("hafleet." + remember);
    var start = (saved && document.getElementById(saved)) || tabs[0];
    if (start) select(start);
  });

  // Confirm dangerous form posts.
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  // Onboarding: poll the token until the agent has used it.
  var poll = document.querySelector("[data-poll]");
  if (poll) {
    var url = poll.getAttribute("data-poll");
    var done = poll.getAttribute("data-done");
    var tick = function () {
      fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (t) {
          if (t && t.host_id) { location.href = done; return; }
          setTimeout(tick, 3000);
        })
        .catch(function () { setTimeout(tick, 5000); });
    };
    setTimeout(tick, 3000);
  }
})();
