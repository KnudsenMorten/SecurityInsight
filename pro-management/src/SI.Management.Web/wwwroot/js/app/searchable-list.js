// Framework WIZARD-1 ("every field with a known set of values is a searchable list, never free text -- in Settings AND
// Get Started"): ONE component for both kinds of field _SettingField draws from a known set (Settings/SettingChoices.cs).
//   select[data-searchable-list]  one value: the select stays the form field (hidden); a text box you type in filters the
//                                 choices (the access picker's combobox: role=combobox + listbox, arrows, Enter, Escape)
//   [data-checks]                 several values: a search box over the boxes; the hidden textarea (the form field) follows
//                                 the ticked boxes -- one per line (a list) or comma separated (a text setting)
// Without this script the select is a plain dropdown and the boxes are shown with their textarea.

var seq = 0;

export function initSearchableLists(root) {
  root.querySelectorAll("select[data-searchable-list]").forEach(initSearchableSelect);
  root.querySelectorAll("[data-checks]").forEach(initChecks);
}

function optionsOf(sel) {
  return Array.prototype.map.call(sel.options, function (o) { return { value: o.value, label: o.textContent.trim(), text: (o.value + " " + o.textContent).toLowerCase() }; });
}

/// One value: a combobox over the select's options. The select keeps the value the form sends.
export function initSearchableSelect(sel) {
  if (sel.dataset.searchableReady) { return; }
  sel.dataset.searchableReady = "1";
  var n = ++seq;
  var box = document.createElement("div");
  box.className = "picker set-list";
  var input = document.createElement("input");
  input.type = "text";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", "sl-list-" + n);
  input.setAttribute("aria-label", (sel.getAttribute("data-list-label") || "Choose a value") + " -- type to search");
  input.placeholder = "Type to search";
  input.disabled = sel.disabled;
  var list = document.createElement("ul");
  list.id = "sl-list-" + n;
  list.className = "picker-list";
  list.setAttribute("role", "listbox");
  list.hidden = true;
  box.appendChild(input);
  box.appendChild(list);
  sel.parentNode.insertBefore(box, sel.nextSibling);
  sel.hidden = true;
  sel.setAttribute("aria-hidden", "true");
  sel.tabIndex = -1;
  // the label's "for" moves to the text box, so a click on the label (and a screen reader) lands where one types
  if (sel.id) { var lab = document.querySelector('label[for="' + sel.id + '"]'); if (lab) { input.id = sel.id + "-search"; lab.setAttribute("for", input.id); } }

  var shown = [];
  var active = -1;

  function current() { var o = sel.options[sel.selectedIndex]; return o ? o.textContent.trim() : ""; }
  function close() { list.hidden = true; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); active = -1; }
  function mark(i) {
    var opts = list.querySelectorAll("[role=option]");
    opts.forEach(function (o, k) { o.setAttribute("aria-selected", k === i ? "true" : "false"); });
    active = i;
    if (i >= 0 && opts[i]) { input.setAttribute("aria-activedescendant", opts[i].id); opts[i].scrollIntoView({ block: "nearest" }); }
  }
  function render(q) {
    q = (q || "").trim().toLowerCase();
    shown = optionsOf(sel).filter(function (o) { return !q || o.text.indexOf(q) >= 0; });
    list.textContent = "";
    if (!shown.length) {
      var none = document.createElement("li");
      none.className = "picker-none";
      none.textContent = "No choice matches";
      list.appendChild(none);
    }
    shown.forEach(function (o, i) {
      var li = document.createElement("li");
      li.id = "sl-" + n + "-" + i;
      li.setAttribute("role", "option");
      li.setAttribute("aria-selected", "false");
      li.textContent = o.label;
      li.addEventListener("mousedown", function (e) { e.preventDefault(); pick(o); });
      list.appendChild(li);
    });
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    var at = shown.findIndex(function (o) { return o.value === sel.value; });
    mark(q ? (shown.length ? 0 : -1) : at);
  }
  function pick(o) {
    if (sel.value !== o.value) { sel.value = o.value; sel.dispatchEvent(new Event("change", { bubbles: true })); }
    input.value = o.label;
    close();
  }
  // after a save (settings.js sets the select's value) or a reset, the text box says the value again
  sel.addEventListener("change", function () { if (document.activeElement !== input) { input.value = current(); } });
  sel.addEventListener("si-sync", function () { input.value = current(); });

  input.value = current();
  input.addEventListener("focus", function () { input.select(); render(""); });
  input.addEventListener("input", function () { render(input.value); });
  input.addEventListener("blur", function () { input.value = current(); close(); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "ArrowDown") { e.preventDefault(); if (list.hidden) { render(""); } else if (shown.length) { mark(Math.min(active + 1, shown.length - 1)); } }
    else if (e.key === "ArrowUp") { e.preventDefault(); if (shown.length) { mark(Math.max(active - 1, 0)); } }
    else if (e.key === "Enter") { if (!list.hidden && active >= 0 && shown[active]) { e.preventDefault(); pick(shown[active]); } }
    else if (e.key === "Escape") { if (!list.hidden) { e.preventDefault(); input.value = current(); close(); } }
  });
}

/// Several values: ticked boxes write the hidden textarea; a search box narrows the list.
export function initChecks(host) {
  if (host.dataset.checksReady) { return; }
  host.dataset.checksReady = "1";
  var area = host.querySelector("textarea[data-checks-value]");
  if (!area) { return; }
  var comma = host.getAttribute("data-sep") === "comma";
  var boxes = Array.prototype.slice.call(host.querySelectorAll('input[type="checkbox"]'));
  function sync() {
    var vals = boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
    area.value = vals.join(comma ? ", " : "\n");
    area.dispatchEvent(new Event("change", { bubbles: true }));
  }
  boxes.forEach(function (b) { b.addEventListener("change", sync); });
  area.hidden = true;
  var filter = host.querySelector("[data-checks-filter]");
  if (filter) {
    filter.hidden = false;
    filter.addEventListener("input", function () {
      var q = filter.value.trim().toLowerCase();
      host.querySelectorAll("li[data-choice-text]").forEach(function (li) { li.hidden = q.length > 0 && li.getAttribute("data-choice-text").indexOf(q) < 0; });
    });
  }
  // after a save (settings.js): the boxes show what is stored
  host.setItems = function (vals) {
    var want = vals.map(function (v) { return String(v).trim().toLowerCase(); });
    boxes.forEach(function (b) { b.checked = want.indexOf(b.value.toLowerCase()) >= 0; });
    area.value = vals.join(comma ? ", " : "\n");
  };
}
