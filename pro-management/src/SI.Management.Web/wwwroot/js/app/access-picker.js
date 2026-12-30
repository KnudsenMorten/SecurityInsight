// #446: Admin > Access -- find the person or group BY NAME. Typing searches the directory (users and groups whose name,
// mail or sign-in name starts with the text); picking one fills the object id, the type and the name of the form. The
// page works without this file: the object id field is always there.
// #1658 (framework WIZARD-1): the SAME dropdown on every field that takes a person or a mail address (initPersonPick) --
// one component, no second picker. Enter on a free-typed text keeps what the field did before (a shared mailbox or an
// outside address stays possible).

// The search-as-you-type dropdown of one input: the listbox, arrows / Enter / Escape, the 503 "directory unavailable" line.
// opts: optionId(i), pick(p), searchUrl(q) | fetch(q) -> Promise<{ found } | { unavailable, found? }>, pickable(p), meta(p).
function combo(input, list, opts) {
  var items = [];
  var active = -1;
  var timer = null;
  var seq = 0;

  function close() { list.hidden = true; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); active = -1; }

  function mark(i) {
    var opts2 = list.querySelectorAll("[role=option]");
    opts2.forEach(function (o, n) { o.setAttribute("aria-selected", n === i ? "true" : "false"); });
    active = i;
    if (i >= 0 && opts2[i]) { input.setAttribute("aria-activedescendant", opts2[i].id); opts2[i].scrollIntoView({ block: "nearest" }); }
  }

  function pick(p) {
    if (opts.pickable && !opts.pickable(p)) { return; }
    opts.pick(p);
    close();
  }

  // PEOPLE-SEARCH-1 point 3: a 503 "directory-unavailable" is said as such -- never "nobody found"
  function render(found, unavailable) {
    items = found;
    list.textContent = "";
    if (unavailable) {
      var na = document.createElement("li");
      na.className = "picker-none";
      na.setAttribute("data-directory-unavailable", "");
      na.textContent = found.length ? "Not everything was searched -- " + unavailable + "." : "Directory unavailable -- " + unavailable + ". This is not \"nobody found\".";
      list.appendChild(na);
    } else if (!found.length) {
      var none = document.createElement("li");
      none.className = "picker-none";
      none.textContent = "No person or group found";
      list.appendChild(none);
    }
    found.forEach(function (p, i) {
      var li = document.createElement("li");
      li.id = opts.optionId(i);
      li.setAttribute("role", "option");
      li.setAttribute("aria-selected", "false");
      if (opts.pickable && !opts.pickable(p)) { li.setAttribute("aria-disabled", "true"); }
      var b = document.createElement("strong"); b.textContent = p.name; li.appendChild(b);
      var s = document.createElement("span"); s.className = "picker-meta"; s.textContent = opts.meta(p); li.appendChild(s);
      li.addEventListener("mousedown", function (ev) { ev.preventDefault(); pick(p); });
      list.appendChild(li);
    });
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    active = -1;
  }

  function search(q) {
    if (opts.fetch) { return opts.fetch(q); }
    return fetch(opts.searchUrl(q), { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 503) { return r.json().then(function (j) { return { unavailable: (j && j.error) || "the directory is not available" }; }, function () { return { unavailable: "the directory is not available" }; }); }
        if (!r.ok) { return { unavailable: "the search did not run (" + r.status + ")" }; }
        return r.json();
      });
  }

  input.addEventListener("input", function () {
    var q = input.value.trim();
    if (timer) { window.clearTimeout(timer); }
    if (q.length < 2) { close(); return; }
    timer = window.setTimeout(function () {
      var mine = ++seq;
      search(q)
        .then(function (found) { if (mine === seq) { if (found && found.unavailable) { render(found.found || [], found.unavailable); } else { render(found || []); } } })
        .catch(function () { if (mine === seq) { render([], "the directory is not available"); } });
    }, 250);
  });

  input.addEventListener("keydown", function (ev) {
    if (list.hidden) { return; }
    if (ev.key === "ArrowDown") { ev.preventDefault(); mark(Math.min(items.length - 1, active + 1)); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); mark(Math.max(0, active - 1)); }
    else if (ev.key === "Enter") { if (active >= 0 && items[active]) { ev.preventDefault(); pick(items[active]); } }
    else if (ev.key === "Escape") { close(); }
  });

  input.addEventListener("blur", function () { window.setTimeout(close, 150); });
}

function accessMeta(p) { return (p.type === "Group" ? "group" : p.guest ? "guest" : "person") + (p.disabled ? " · account disabled" : "") + (p.mail ? " · " + p.mail : ""); }

export function initAccessPicker(root) {
  var input = root.querySelector("[data-picker-input]");
  var list = root.querySelector("[data-picker-list]");
  var chosen = root.querySelector("[data-picker-chosen]");
  var form = root.closest("form");
  var url = root.getAttribute("data-search-url") || "";
  if (!input || !list || !form || !url) { return; }
  var idBox = form.querySelector("[name=PrincipalId]");
  var typeBox = form.querySelector("[name=PrincipalType]");
  var nameBox = form.querySelector("[name=DisplayName]");
  var mailBox = form.querySelector("[name=AccountMail]");

  combo(input, list, {
    optionId: function (i) { return "a-find-opt-" + i; },
    searchUrl: function (q) { return url + "&q=" + encodeURIComponent(q); },
    meta: accessMeta,
    pick: function (p) {
      if (idBox) { idBox.value = p.id; }
      if (typeBox) { typeBox.value = p.type; }
      if (nameBox) { nameBox.value = p.name; }
      if (mailBox) { mailBox.value = p.mail || ""; }
      if (typeBox) { typeBox.dispatchEvent(new Event("change", { bubbles: true })); }
      input.value = p.name;
      if (chosen) { chosen.hidden = false; chosen.textContent = (p.type === "Group" ? "Group" : p.guest ? "Guest" : "Person") + ": " + p.name + (p.mail ? " (" + p.mail + ")" : "") + " -- object id " + p.id; }
    },
  });
}

var pickSeq = 0;

/// #1658: the person picker on ONE field that takes a person or a mail address (data-person-pick + data-search-url).
///   data-person-pick="mail" -- picking puts the person's / group's mail into the field (a group or person without one
///                              is listed but cannot be picked); "name" -- the name goes into the field.
///   data-fill-id / data-fill-name / data-fill-mail / data-fill-kind -- selectors (inside the field's form, else the page)
///                              of other fields the pick fills: the object id, the name, the mail, "user" / "group";
///                              data-fill-guest-id -- the object id, only when a guest is picked.
/// opts (from code): onPick(p) instead of writing the field (the address chips), fetch(q) (another source's answer).
/// Enter with no option highlighted does what the field did before: typing a shared mailbox or an outside address works.
export function initPersonPick(input, opts) {
  opts = opts || {};
  if (!input || input.getAttribute("data-person-pick-on") === "true") { return; }
  var url = input.getAttribute("data-search-url") || "";
  if (!url && !opts.fetch) { return; }
  input.setAttribute("data-person-pick-on", "true");
  var mode = input.getAttribute("data-person-pick") || "mail";
  var scope = input.closest("form") || document;
  function field(attr) { var sel = input.getAttribute(attr); return sel ? scope.querySelector(sel) : null; }

  var wrap = document.createElement("div");
  wrap.className = "person-pick";
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  var list = document.createElement("ul");
  var n = ++pickSeq;
  list.id = "person-pick-" + n;
  list.className = "picker-list";
  list.setAttribute("role", "listbox");
  list.hidden = true;
  wrap.appendChild(list);
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", list.id);
  input.setAttribute("autocomplete", "off");

  combo(input, list, {
    optionId: function (i) { return list.id + "-opt-" + i; },
    searchUrl: function (q) { return url + (url.indexOf("?") >= 0 ? "&" : "?") + "q=" + encodeURIComponent(q); },
    fetch: opts.fetch,
    pickable: function (p) { return mode !== "mail" || !!p.mail; },
    meta: function (p) { return accessMeta(p) + (mode === "mail" && !p.mail ? " · no mail address" : ""); },
    pick: function (p) {
      if (opts.onPick) { opts.onPick(p); return; }
      input.value = mode === "mail" ? p.mail : p.name;
      var id = field("data-fill-id") || (p.guest ? field("data-fill-guest-id") : null), name = field("data-fill-name"), mail = field("data-fill-mail"), kind = field("data-fill-kind");
      if (id && p.id) { id.value = p.id; }
      if (name) { name.value = p.name; }
      if (mail) { mail.value = p.mail || ""; }
      if (kind) { kind.value = p.type === "Group" ? "group" : "user"; }
      [input, id, name, mail, kind].forEach(function (f) { if (f) { f.dispatchEvent(new Event("change", { bubbles: true })); } });
    },
  });
}

/// #1658: every marked field of the page.
export function initPersonPicks(root) {
  (root || document).querySelectorAll("input[data-person-pick][data-search-url]:not([data-search-url=''])").forEach(function (i) { initPersonPick(i); });
}

// #765: the Access form -- the scope only while the role is Delegated, the mail forward only for a person; after a save
// the saved row of the table is scrolled into view (it is highlighted by the page).
export function initAccessForm(form) {
  var role = form.querySelector("[data-access-role]");
  var type = form.querySelector("[data-access-type]");
  var scope = form.querySelector("[data-access-scope]");
  var fwd = form.querySelector("[data-access-forward]");
  function apply() {
    if (role && scope) { scope.hidden = role.value !== "Delegated"; }
    if (type && fwd) { fwd.hidden = type.value === "Group"; }
  }
  if (role) { role.addEventListener("change", apply); }
  if (type) { type.addEventListener("change", apply); }
  apply();
  var saved = document.querySelector("tr[data-saved=true]");
  if (saved) { saved.scrollIntoView({ block: "center" }); }
}
