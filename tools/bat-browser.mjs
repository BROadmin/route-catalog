import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";

const stage = fileURLToPath(new URL(".", import.meta.url));
const source = resolve(process.argv[2]);
const out = resolve(process.argv[3] || join(stage, "bat-browser"));
const inventory = process.argv[5] && resolve(process.argv[5]);
const publication = await readFile(process.argv[4]);
const counts = Object.fromEntries(JSON.parse(publication).services.map(row => [row.id, row.multipart?.routes ?? row.records.ipv4]));
const assets = join(source, "webui/static");
const bytes = path => readFile(join(source, path));
const digest = data => createHash("sha256").update(data).digest("hex");
const frozen = inventory && await readFile(inventory);
async function verifyFrozenSource() {
    if (!frozen) return;
    const manifest = JSON.parse(frozen).files;
    const entries = Object.entries(manifest);
    assert(entries.length > 1000, "expected the full source inventory");
    for (let cursor = 0; cursor < entries.length; cursor += 32) {
        await Promise.all(entries.slice(cursor, cursor + 32).map(async ([name, expected]) => {
            assert(!relative(source, resolve(source, name)).startsWith(".."), `outside frozen source: ${name}`);
            assert.equal(digest(await bytes(name)), expected, `frozen source differs: ${name}`);
        }));
    }
    assert.equal(digest(await readFile(inventory)), digest(frozen), "inventory changed while the browser was running");
}
await verifyFrozenSource();
const test = (await bytes("areas/routes/approved_bat_release_test.go")).toString("utf8");
const expected = ["International", "Russian"].map(group => test.match(new RegExp(`^const approved${group}BAT = \x60([^\x60]+)\x60$`, "m"))[1].split(" "));
assert.deepEqual(expected.map(group => group.length), [46, 24]);
const approved = JSON.parse(await readFile(join(stage, "approved-cards.json"), "utf8")).services;
assert(approved.every(row => counts[row.id] > 0));
assert.deepEqual(new Set(approved.map(row => row.id)), new Set(expected.flat()));
for (const [index, group] of expected.entries()) {
    assert.deepEqual(new Set(approved.filter(row => row.russian === Boolean(index)).map(row => row.id)), new Set(group));
}
const snapshotsPath = "areas/routes/sources/web-bat-snapshots.json";
const snapshotsData = await bytes(snapshotsPath);
const snapshots = JSON.parse(snapshotsData);
const stock = approved.filter(row => !row.id.startsWith("service-"));
const additional = approved.filter(row => row.id.startsWith("service-")).map(row => {
    const snapshot = snapshots[row.id];
    return {id: row.id, name: row.name, russian: row.russian, available: true, domainAvailable: true,
        source: snapshot?.rockBlack.url, description: snapshot && `Проверенные IPv4 для веб-доступа: ${snapshot.hosts.join(", ")}.`};
});

const phases = {
    download: {action: "download", label: "Скачать маршруты"},
    verify: {action: "verify", label: "Подготовить к установке"},
    install: {action: "export", label: "Установить"},
    update: {action: "export", label: "Обновить"},
    check: {action: "check", label: "Проверить обновления"},
    delete: {action: "delete", label: "Удалить"}
};
const bootstrap = `<script>
const phase = new URLSearchParams(location.search).get("phase") || "download";
const counts = ${JSON.stringify(counts)};
const providers = ${JSON.stringify(snapshots)};
const rosters = ${JSON.stringify(approved)};
const secondary = ${JSON.stringify(additional)};
const checks = {operationLock:{ok:true}, ndmc:{ok:true}, keenetic:{ok:true}, storage:{ok:true}, localSet:{ok:true}};
window.witness = [];
function version(id, changed) {
    const view = providers[id];
    const key = changed ? "candidate" : "original";
    return {contentSha256:key, sourceSetSha256:key, sourceCommit:"e".repeat(40), routeCount:counts[id],
        sourceFiles:[{name:"rockblack-" + id + ".bat",htmlUrl:view?.rockBlack.url || "https://raw.githubusercontent.com/"},
                     {name:"impdomain-" + id + ".bat",htmlUrl:view?.impDomain.url || "https://impdomain.com/"}]};
}
function bundle(id) {
    const before = version(id, false), available = version(id, phase === "update");
    const installed = ["check", "delete", "update"].includes(phase);
    const download = phase !== "download";
    const verified = download && phase !== "verify";
    return {id, bundleId:id, routeCount:available.routeCount, metadata:{sourceFileCount:2}, availableVersion:download ? available : null,
        downloadedVersion:download ? available : null, installedVersion:installed ? before : null,
        routerPresence:{available:true, registered:installed, complete:installed, actualInstalled:installed,
            expectedRouteCount:before.routeCount, presentRouteCount:installed ? before.routeCount : 0},
        verifyResult:verified ? {success:true, contentSha256:available.contentSha256, local:{valid:true},
            keenetic:{available:true, status:phase === "update" ? "update_pending" : installed ? "complete" : "not_installed"}} : null};
}
window.BROrayUI = {toast(message, level) { if (level === "error") document.body.dataset.fixtureError = message; },
    redirectToLogin() { document.body.dataset.fixtureError = "Unexpected login redirect"; }, async apiRequest(url, options) {
        const path = new URL(url, location.href), id = path.searchParams.get("bundleId");
        const action = path.pathname.split("/").at(-1).replace(".cgi", "");
        if (action === "session") return {user:"fixture"};
        if (action === "catalog-summary") return {bundles:rosters.map(row => bundle(row.id)), additionalServices:secondary,
            totals:{bundleCount:70, attentionCount:0, installedCount:0}};
        if (action === "native-domain-preview") return {success:true, data:{presets:rosters,
            pendingPresets:[], retiredPresets:[{id:"service-hornet",name:"Hornet"}]}};
        if (action === "native-domain-apply") return {success:true, data:{states:{}, defaultAccess:"configured"}};
        if (options?.method !== "POST" || !rosters.some(row => row.id === id)) throw Error("Unexpected request " + url);
        window.witness.push({action,id,token:path.searchParams.get("preflightToken"),requested:path.searchParams.get("action")});
        if (action === "preflight") return {ready:true, operation:phase, requestedAction:path.searchParams.get("action"),
            checks, token:"isolated-" + id};
        if (["export", "delete"].includes(action) && path.searchParams.get("preflightToken") !== "isolated-" + id) {
            throw Error("Mutation was not associated with its confirmation");
        }
        if (action === "check") return {...bundle(id), availableVersion:version(id, false)};
        return bundle(id);
    }};
window.BROrayDialogs = {async confirm(data) { window.witness.push({action:"confirm", label:data.confirmText}); return true; }};
window.BROrayPolicy = {createClient:() => ({snapshot:() => ({policy:{state:{rules:[]}}}), refresh:async()=>{}, refreshSchedule:async()=>{}})};
window.addEventListener("error", event => { document.body.dataset.fixtureError = event.message; });
</script>`;

const scripts = /\/(?:icons|theme-init|route-card|routes-catalog|routing-policy-page)\.js\?/;
const types = {".html":"text/html; charset=utf-8", ".js":"application/javascript", ".css":"text/css", ".svg":"image/svg+xml",
    ".png":"image/png", ".ico":"image/x-icon", ".webp":"image/webp", ".woff2":"font/woff2"};
const server = createServer(async (req, res) => {
    try {
        const path = resolve(assets, "." + new URL(req.url, "http://fixture.invalid").pathname);
        if (relative(assets, path).startsWith("..")) throw Error("outside fixture");
        const ext = extname(path), data = await readFile(path);
        if (types[ext]) res.setHeader("content-type", types[ext]);
        res.end(ext !== ".html" ? data : data.toString("utf8")
            .replace(/<script\b[^>]+src="([^"]+)"[^>]*><\/script>/g, (tag, src) => scripts.test(src) ? tag : "")
            .replace("</head>", bootstrap + "</head>"));
    } catch { res.statusCode = 404; res.end(); }
});

await mkdir(out);
const executable = process.env.CHROME_BIN || (process.platform === "win32" ?
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" : "google-chrome");
let socket, send, browser;
async function devtoolsAddress() {
    // Retry only before connecting. A failed card assertion must fail the run.
    for (let attempt = 1; attempt <= 2; attempt++) {
        const profile = await mkdtemp(join(tmpdir(), "broray-catalog-"));
        const child = spawn(executable,
            ["--headless=new", "--disable-gpu", "--disable-background-networking", "--disable-component-update",
                "--no-first-run", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
                "--user-data-dir=" + profile, "--remote-debugging-port=0", "about:blank"],
            {windowsHide:true, stdio:"ignore"});
        browser = child;
        child.unref();
        let launchError;
        child.once("error", err => { launchError = err; });
        const deadline = Date.now() + 45000;
        while (Date.now() < deadline && child.exitCode === null && child.signalCode === null && !launchError) {
            try {
                const [port,path] = (await readFile(join(profile,"DevToolsActivePort"),"utf8")).trim().split(/\r?\n/);
                if (/^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535 && path?.startsWith("/devtools/browser/")) {
                    return "ws://127.0.0.1:" + port + path;
                }
            } catch (error) {
                if (error.code !== "ENOENT") throw error;
            }
            await delay(200);
        }
        if (launchError) throw launchError;
        const reason = child.exitCode ?? child.signalCode ?? "timeout after 45s";
        if (child.exitCode === null && child.signalCode === null) child.kill();
        const message = executable + " DevTools startup failed (attempt " + attempt + "): " + reason;
        if (attempt === 2) throw Error(message);
        console.warn("::warning::" + message + ". Retrying with a fresh profile.");
    }
}

try {
    await new Promise(resolve => server.listen(0,"127.0.0.1",resolve));
    socket = new WebSocket(await devtoolsAddress());
    await new Promise((resolve,reject) => {
        socket.addEventListener("open",resolve,{once:true});
        socket.addEventListener("error",reject,{once:true});
    });
    const pending = new Map();
    let serial = 0;
    socket.addEventListener("message", event => {
        const message = JSON.parse(event.data), call = pending.get(message.id);
        if (!call) return;
        pending.delete(message.id);
        if (message.error) call.reject(Error(message.error.message));
        else call.resolve(message.result);
    });
    send = (method,params = {},sessionId) => new Promise((resolve,reject) => {
        pending.set(++serial,{resolve,reject});
        socket.send(JSON.stringify({id:serial, method, params, sessionId}));
    });
    const {targetId} = await send("Target.createTarget", {url:"about:blank"});
    const {sessionId} = await send("Target.attachToTarget", {targetId,flatten:true});
    const evaluate = async expression => {
        const result = await send("Runtime.evaluate", {expression, awaitPromise:true, returnByValue:true}, sessionId);
        if (result.exceptionDetails) throw Error(result.result.description);
        return result.result.value;
    };
    const byId = Object.fromEntries(approved.map(row => [row.id, {group:row.russian ? "russian" : "international"}]));
    const reports = [];
    const expectedNames = [false,true].map(russian => approved.filter(row => row.russian === russian).map(row => row.name)
        .sort((a,b) => a.localeCompare(b,"ru",{sensitivity:"base"})));
    for (const width of [1440,768,390,320]) {
        await send("Emulation.setDeviceMetricsOverride", {width,height:900,deviceScaleFactor:1,mobile:width < 800}, sessionId);
        for (const [phase, {action,label}] of Object.entries(phases)) {
            await send("Page.navigate", {url:`http://127.0.0.1:${server.address().port}/routes-import.html?phase=${phase}`}, sessionId);
            let ready = false;
            for (let i=0; i<70 && !ready; i++) {
                await delay(100);
                ready = await evaluate(`location.search === "?phase=${phase}" && !!document.querySelector("#routes-bundles .route-catalog-divider")`);
            }
            if (!ready) console.error("Navigation witness", await evaluate("JSON.stringify({href:location.href,title:document.title,cards:document.querySelectorAll('[data-route-card]').length,fixtureError:document.body?.dataset.fixtureError,description:document.body?.textContent?.trim().slice(0,320)})"));
            assert.equal(ready,true,`${phase} ${width}px did not mount`);
            const seen = await evaluate(`(async () => {
                const root = document.querySelector("#routes-bundles"), children = [...root.children];
                const divider = children.findIndex(node => node.classList.contains("route-catalog-divider"));
                const names = items => items.map(card => card.querySelector("h2,h3").textContent);
                const cards = [...root.querySelectorAll("[data-route-card]")];
                const ids = [], missing = [], icons = [];
                await Promise.all(cards.map(async card => {
                    const id = card.dataset.bundleId, button = card.querySelector('[data-action=${action}]');
                    ids.push(id);
                    if (!button || button.hidden || button.disabled || !(button.getAttribute('aria-label') || button.title || button.textContent.trim()).includes(${JSON.stringify(label)}) ||
                        card.querySelector('[data-field="source-count"]').textContent !== "2") missing.push(id);
                    if (${JSON.stringify(phase)} === "download") {
                        const img = card.querySelector("img");
                        if (!img || new URL(img.src).origin !== location.origin) return;
                        img.loading = "eager";
                        try { await img.decode(); if (img.naturalWidth) icons.push(id); } catch { /* Report as absent. */ }
                    }
                }));
                return {groups:[names(children.slice(0,divider)),names(children.slice(divider+1))],
                    ids, missing, icons, overflow:document.documentElement.scrollWidth > document.documentElement.clientWidth};
            })()`);
            assert.deepEqual(seen.groups,expectedNames,`${phase} ${width}px groups`);
            assert.equal(seen.ids.length,70);
            assert.deepEqual(new Set(seen.ids),new Set(Object.keys(byId)));
            assert.deepEqual(seen.missing,[],`${phase} ${width}px missing enabled controls`);
            assert.equal(seen.overflow,false,`${phase} ${width}px horizontal overflow`);
            if (phase === "download") assert.equal(seen.icons.length,70,`${width}px favicons`);
            if (width === 320) {
                const calls = await evaluate(`(async () => {
                    for (const id of ${JSON.stringify(seen.ids)}) {
                        const node = document.querySelector('[data-route-card][data-bundle-id="' + id + '"] [data-action=${action}]');
                        if (!node || node.disabled || node.hidden) throw Error('Cannot click ' + id);
                        node.click();
                        for (let i=0;i<80 && node.disabled;i++) await new Promise(resolve => setTimeout(resolve,1));
                        if (document.body.dataset.fixtureError) throw Error(document.body.dataset.fixtureError);
                    }
                    return window.witness;
                })()`);
                const direct = calls.filter(item => item.action === action);
                assert.equal(direct.length,70,`${phase} calls`);
                assert.deepEqual(new Set(direct.map(item => item.id)),new Set(seen.ids));
                if (action === "export" || action === "delete") {
                    assert.equal(calls.filter(item => item.action === "confirm" && item.label === label).length,70);
                    assert.equal(calls.filter(item => item.action === "preflight" && item.requested === action).length,70);
                    assert(direct.every(item => item.token === `isolated-${item.id}`));
                }
                for (const id of seen.ids) byId[id][phase] = true;
            }
            if (phase === "download") for (const id of seen.icons) byId[id].favicon = true;
            for (const id of seen.ids) byId[id].alphabetical = true;
            reports.push({width, phase, cards:seen.ids.length, clickVerified:width === 320});
            process.stdout.write(`${width}px ${phase}: ${seen.ids.length}\n`);
        }
    }
    await send("Page.navigate", {url:`http://127.0.0.1:${server.address().port}/routes-domains.html`}, sessionId);
    let domainCards = [];
    for (let i=0; i<70 && domainCards.length===0; i++) {
        await delay(100);
        domainCards = await evaluate(`location.pathname === "/routes-domains.html" ? [...document.querySelectorAll("[data-domain-preset]")].map(node => ({id:node.dataset.domainPreset,hasAction:!!node.querySelector(".policy-domain-actions button")})) : []`);
    }
    assert.deepEqual(new Set(domainCards.map(card => card.id)), new Set(Object.keys(byId)));
    assert.equal(domainCards.length,70);
    assert(domainCards.every(card=>card.hasAction));
    const report = {domainCards, mode:"isolated-browser-api-fixture", cards:byId, viewports:reports,
        manifestSHA256:digest(publication), inputSnapshotSHA256:digest(snapshotsData), webAssetSHA256:digest(await bytes("webui/static/assets/js/routes-catalog.js"))};
    if (frozen) {
        await verifyFrozenSource();
        report.sourceInventorySHA256 = digest(frozen);
    }
    await writeFile(join(out,"result.json"),JSON.stringify(report,null,2)+"\n",{flag:"wx"});
} finally {
    if (send) await Promise.race([send("Browser.close").catch(() => undefined),delay(3000)]);
    if (socket) socket.close();
    if (!send && browser?.exitCode === null && browser.signalCode === null && !browser.killed) browser.kill();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
}
