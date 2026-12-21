"""Client-side counting for the kind headlines while a search is active.

Appended to the base script (see :mod:`_assets`), whose ``applyFilters`` calls
``rowMatch`` per client row and ``setFootprint`` per kind section. Kept apart
so the base script stays under the repo's per-file line limit.
"""

FOOTPRINT_JS = """
function num(n) { return n.toLocaleString('en-US'); }
function plural(n, noun) { return num(n) + ' ' + noun + (n === 1 ? '' : 's'); }

// What a client row contributes under the active filters: {c, r}, its matching
// clients and their requests ({c: 0} hides the row). A grouped actor row (marked
// by data-extra, the text its whole group shares) is counted member by member --
// a member matches on its own text or the shared text -- so searching one member's
// IP counts that member, not the group. Any other row is a single client.
function rowMatch(row, query) {
  var none = { c: 0, r: 0 };
  var extra = row.getAttribute('data-extra');
  if (extra === null) {
    var hay = row.getAttribute('data-filter') || '';
    var ok = (query === '' || hay.indexOf(query) !== -1) &&
      (activeNet === null || rowInNet(row, activeNet));
    return ok ? { c: +row.getAttribute('data-clients'), r: +row.getAttribute('data-reqs') } : none;
  }
  var shared = query === '' || extra.indexOf(query) !== -1, c = 0, r = 0;
  var m = row.nextElementSibling;
  for (; m && m.classList.contains('amem'); m = m.nextElementSibling) {
    if (!shared && (m.getAttribute('data-filter') || '').indexOf(query) === -1) continue;
    if (activeNet !== null && !rowInNet(m, activeNet)) continue;
    c++;
    r += +m.getAttribute('data-reqs');
  }
  return { c: c, r: r };
}

// Rewrite a section's headline footprint from its surviving rows. Only the listed
// (highest-volume) clients are searchable: with unlisted ones, the match is a floor.
function setFootprint(sec, filtered) {
  var fp = sec.querySelector('.footprint');
  if (!fp) return;
  if (fp.getAttribute('data-full') === null) fp.setAttribute('data-full', fp.textContent);
  fp.removeAttribute('title');
  if (!filtered) { fp.textContent = fp.getAttribute('data-full'); return; }
  var rows = sec.querySelectorAll('tr.frow'), c = 0, r = 0;
  for (var i = 0; i < rows.length; i++) {
    if (rows[i].style.display === 'none') continue;
    c += rows[i]._m.c;
    r += rows[i]._m.r;
  }
  fp.textContent = num(c) + ' of ' + plural(+fp.getAttribute('data-clients'), 'client') +
    ' \\u00b7 ' + num(r) + ' of ' + plural(+fp.getAttribute('data-reqs'), 'request');
  if (fp.hasAttribute('data-partial'))
    fp.title = 'Only the clients listed below are searched; the rest of this kind are not counted.';
}
""".strip()
