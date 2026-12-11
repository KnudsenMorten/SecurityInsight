// #335: a department's PEOPLE TABLE (Admin > Departments, new and existing). The page works without this file (one
// blank row, Remove is a tick box); here: "+ Add person" adds a row, the person field suggests people as you type
// (the directory's users and groups, and people already on a department) -- #1658: in the shared person picker's
// dropdown (access-picker.js), no second picker -- and an e-mail address nobody knows opens the outside-person fields
// (name, company).

import { initPersonPick } from "./access-picker.js";

var MAIL = /^[^@\s;,<>"]+@[^@\s;,<>"]+\.[A-Za-z]{2,}$/;

export function initPeopleTable(root) {
  var tbody = root.querySelector("[data-people-rows] tbody");
  var tpl = root.querySelector("template[data-person-template]");
  var add = root.querySelector("[data-add-person]");
  var url = root.getAttribute("data-search-url") || "";
  var known = {};
  if (!tbody) { return; }

  // review round 2: "directory unavailable" is a VISIBLE line above the table (role status), never only a tooltip
  var note = root.querySelector("[data-directory-unavailable]");
  if (!note) {
    note = document.createElement("p");
    note.className = "notice";
    note.setAttribute("role", "status");
    note.setAttribute("data-directory-unavailable", "");
    note.hidden = true;
    var table = root.querySelector("[data-people-rows]");
    if (table && table.parentNode) { table.parentNode.insertBefore(note, table); } else { root.appendChild(note); }
  }
  function say(text) { note.textContent = text || ""; note.hidden = !text; }

  function outside(row, input) {
    var box = row.querySelector("[data-person-outside]");
    if (!box) { return; }
    var v = input.value.trim().toLowerCase();
    box.hidden = !(MAIL.test(v) && !known[v]);
  }

  // the department picker's answer ({ value, label, type }) as the person picker lists it; the value is what the field takes
  function asPerson(s) {
    known[String(s.value).toLowerCase()] = s;
    return { id: "", type: s.type === "group" || s.type === "Group" ? "Group" : "User", name: s.label, mail: s.value, value: s.value };
  }

  function search(q) {
    return fetch(url + (url.indexOf("?") >= 0 ? "&" : "?") + "q=" + encodeURIComponent(q), { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (r) {
        // PEOPLE-SEARCH-1 point 3: 503 "directory-unavailable" is said on the field -- never read as "nobody found" -- and
        // the people already on a department (the answer's "known") are still offered; any other error is said too
        if (r.status === 503) {
          say("Directory unavailable: people could not be searched now -- pick someone already on a department, or type the e-mail address.");
          return r.json().then(function (j) { return { found: ((j && j.known) || []).map(asPerson), unavailable: (j && j.error) || "the directory is not available" }; },
                               function () { return { found: [], unavailable: "the directory is not available" }; });
        }
        if (!r.ok) {
          say("The search did not run (" + r.status + ") -- type the e-mail address.");
          return { found: [], unavailable: "the search did not run (" + r.status + ")" };
        }
        say("");
        return r.json().then(function (items) { return (items || []).map(asPerson); });
      })
      .catch(function () { say("The search did not run -- type the e-mail address."); return { found: [], unavailable: "the directory is not available" }; });
  }

  function wire(row) {
    var remove = row.querySelector("[data-person-remove]");
    if (remove) { remove.addEventListener("change", function () { row.classList.toggle("removing", remove.checked); }); }
    var input = row.querySelector("[data-person-input]");
    if (!input) { return; }
    input.addEventListener("input", function () { outside(row, input); });
    input.addEventListener("change", function () { outside(row, input); });
    if (url) {
      input.setAttribute("data-person-pick", "mail");
      initPersonPick(input, { fetch: search, onPick: function (p) { input.value = p.value; outside(row, input); input.dispatchEvent(new Event("change", { bubbles: true })); } });
    }
  }

  tbody.querySelectorAll("[data-person-row]").forEach(wire);

  if (add && tpl) {
    add.hidden = false;
    add.addEventListener("click", function () {
      var i = tbody.querySelectorAll("[data-person-row]").length;
      tbody.insertAdjacentHTML("beforeend", tpl.innerHTML.replace(/__i__/g, String(i)));
      var row = tbody.lastElementChild;
      wire(row);
      var input = row.querySelector("[data-person-input]");
      if (input) { input.focus(); }
    });
  }
}
