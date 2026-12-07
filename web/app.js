"use strict";

const get = id => document.getElementById(id);
const list = get("routes");
const rows = Array.from(list.children);
const query = get("query");
const sort = get("sort");
const category = get("category");
const format = get("format");
const provider = get("provider");
const ipv6 = get("ipv6");
const toggle = get("toggle");
const filters = get("filters");
const empty = get("empty");
const tabs = Array.from(document.querySelectorAll(".tab"));
const reset = Array.from(document.querySelectorAll("[data-reset]"));
const byName = new Intl.Collator("ru", { sensitivity: "base", numeric: true });

function normalize(value) {
  return value.normalize("NFKC").toLocaleLowerCase("ru").replaceAll("ё", "е").trim().replace(/\s+/g, " ");
}

for (const row of rows) row.dataset.search = normalize(row.dataset.search);

function alphabetical(a, b) {
  return byName.compare(a.dataset.name, b.dataset.name) || a.id.localeCompare(b.id, "en");
}

const compare = {
  name: alphabetical,
  updated: (a, b) => b.dataset.updated.localeCompare(a.dataset.updated) || alphabetical(a, b),
  size: (a, b) => (Number(a.dataset.batSize) || Infinity) - (Number(b.dataset.batSize) || Infinity) || alphabetical(a, b),
};

function expand(value) {
  toggle.setAttribute("aria-expanded", String(value));
  filters.hidden = !value;
}

function restore() {
  const params = new URLSearchParams(location.search);
  query.value = (params.get("q") || "").slice(0, 160);
  for (const [select, key, fallback] of [[category, "category", ""], [format, "format", ""],
                                         [provider, "provider", ""], [sort, "sort", "name"]]) {
    const value = params.get(key);
    select.value = Array.from(select.options).some(option => option.value === value) ? value : fallback;
  }
  ipv6.checked = params.get("ip") === "ipv6";
}

function parameters() {
  const params = new URLSearchParams();
  for (const [key, value] of [["q", query.value.trim()], ["category", category.value], ["format", format.value],
                              ["provider", provider.value],
                              ["ip", ipv6.checked ? "ipv6" : ""], ["sort", sort.value === "name" ? "" : sort.value]]) {
    if (value) params.set(key, value);
  }
  return params.toString();
}

function render() {
  const term = normalize(query.value);
  const applied = [category.value, format.value, provider.value, ipv6.checked].filter(Boolean).length;
  get("filter-count").textContent = applied ? "(" + applied + ")" : "";
  let matches = 0;
  for (const row of rows) {
    const item = row.dataset;
    row.hidden = !(item.search.includes(term) && (!category.value || item.category === category.value)
      && (!format.value || item.formats.split(" ").includes(format.value))
      && (!provider.value || item.providers.split(" ").includes(provider.value))
      && (!ipv6.checked || item.ipv6 === "true"));
    if (!row.hidden) matches++;
  }
  const sorting = compare[sort.value];
  if (list.dataset.sort !== sort.value) {
    for (const row of rows.slice().sort(sorting)) list.append(row);
    list.dataset.sort = sort.value;
  }
  get("results").textContent = "Показано " + matches + " из " + rows.length;
  list.hidden = !matches;
  empty.hidden = Boolean(matches);
  get("clear-query").hidden = !query.value;
  empty.querySelector("[data-reset]").hidden = !applied;
  const search = parameters();
  for (const tab of tabs) {
    const destination = new URL(tab.href);
    destination.search = search;
    tab.href = destination.href;
  }
}

function change(mode) {
  const url = new URL(location.href);
  url.search = parameters();
  if (url.href !== location.href && location.protocol !== "file:") history[mode + "State"](null, "", url);
  render();
}

restore();
get("toolbar").hidden = false;
expand(matchMedia("(min-width: 701px)").matches);
render();
toggle.addEventListener("click", () => expand(filters.hidden));
query.addEventListener("input", () => change("replace"));
for (const input of [sort, category, format, provider, ipv6]) input.addEventListener("change", () => change("push"));
for (const button of reset) {
  button.addEventListener("click", () => {
    category.value = format.value = provider.value = "";
    ipv6.checked = false;
    change("push");
    if (empty.hidden && button.closest("#empty")) query.focus();
  });
}
get("clear-query").addEventListener("click", () => {
  query.value = "";
  change("push");
  query.focus();
});
window.addEventListener("popstate", () => { restore(); render(); });
const help = get("import");
if (location.hash === "#import") help.open = true;
document.querySelector('a[href="#import"]').addEventListener("click", () => { help.open = true; });
