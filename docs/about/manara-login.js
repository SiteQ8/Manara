// The pretend login of lesson 6, on the page about Manara: what is typed, the query it makes and what the table answers.
// The reading of the query is the lesson's own (docs/app/lessons.js, manara/sqli.py). hand/Manara.py holds it against the Python side each time the page is printed.
(function () {
  'use strict';
  var USERS = [['admin', 's3cr3t-admin-pw'], ['maryam', 'correct horse battery'], ['khaled', 'hunter2']];
  function split(clause, word) {
    var parts = [], buf = '', i = 0, inside = false, up = clause.toUpperCase(), key = ' ' + word + ' ', c;
    while (i < clause.length) {
      c = clause[i];
      if (c === "'") { inside = !inside; buf += c; i++; continue; }
      if (!inside && up.substr(i, key.length) === key) { parts.push(buf); buf = ''; i += key.length; continue; }
      buf += c; i++;
    }
    parts.push(buf); return parts;
  }
  function value(t, row) { t = t.trim(); if (t.length >= 2 && t[0] === "'" && t[t.length - 1] === "'") return t.slice(1, -1); return Object.prototype.hasOwnProperty.call(row, t) ? row[t] : t; }
  function holds(atom, row) { atom = atom.trim().replace(/^[()]+|[()]+$/g, '').trim(); var i = atom.indexOf('='); return i >= 0 && value(atom.slice(0, i), row) === value(atom.slice(i + 1), row); }
  function where(clause, row) { return split(clause, 'OR').some(function (o) { return split(o, 'AND').every(function (a) { return holds(a, row); }); }); }
  function pasted(u, p) {
    var q = "SELECT * FROM users WHERE username='" + u + "' AND password='" + p + "'", clause = q.slice(q.indexOf(' WHERE ') + 7);
    return USERS.filter(function (r) { return where(clause, { username: r[0], password: r[1] }); }).map(function (r) { return r[0]; });
  }
  function apart(u, p) { return USERS.some(function (r) { return r[0] === u && r[1] === p; }); }
  if (typeof module !== 'undefined') { module.exports = { pasted: pasted, apart: apart }; return; }

  var box = document.querySelector('.login'); if (!box) return;
  var say = JSON.parse(box.getAttribute('data-say')), form = box.querySelector('form'), q = box.querySelector('.q'), vals = box.querySelector('.vals'), end = box.querySelector('.end');
  function put(node, bits) { node.textContent = ''; bits.forEach(function (b, i) { var n = document.createElement(i % 2 ? 'mark' : 'span'); n.textContent = b; node.appendChild(n); }); }
  function run() {
    var u = form.u.value, p = form.p.value, safe = form.how.value === 'safe', right = apart(u, p), rows, k;
    if (safe) { put(q, ['SELECT * FROM users WHERE username=? AND password=?']); put(vals.querySelector('pre'), ['', u, '\n', p]); k = right ? 'right' : 'apart'; }
    else { put(q, ["SELECT * FROM users WHERE username='", u, "' AND password='", p, "'"]); rows = pasted(u, p); k = !rows.length ? 'none' : rows.length === USERS.length ? 'all' : right && rows.length === 1 ? 'right' : 'some'; }
    vals.hidden = !safe; end.textContent = say[k].replace('{u}', u).replace('{rows}', (rows || []).join(say.join));
    end.className = 'end ' + (k === 'all' || k === 'some' ? 'bad' : 'ok');
  }
  form.querySelector('fieldset').disabled = false;
  form.addEventListener('input', run);
  form.addEventListener('submit', function (e) { e.preventDefault(); run(); });
  form.addEventListener('click', function (e) { var b = e.target.closest('[data-p]'); if (b) { form.p.value = b.getAttribute('data-p'); run(); } });
  run();
})();
