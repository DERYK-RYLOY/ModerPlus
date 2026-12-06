import {
    AppInfo, PickTargetFile, RememberTarget, RecentTargets, ForgetRecentTargets, Overview,
    LoadTarget, ListSections, DataDirectories, BinaryInfo, FindString, FindPattern,
    Disassemble, FindCodeCaves, IsManaged, ListPresets, ApplyPreset, PreviewPatch,
    ApplyPatch, ApplyPatchRVA, PatchHistory, UndoLast, Rollback, InvertBranch, NopCall,
    ForceReturnTrue, ForceReturnFalse, MCPStatus, StartMCP, StopMCP, GetActivity,
    ListMCPTools, EmitOpenCodeConfig, EmitClaudeConfig, InspectPurchaseGates,
    OpenInExplorer, OpenBackupFolder,
} from '../wailsjs/go/main/App';
import { OnFileDrop } from '../wailsjs/runtime/runtime';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
    page: 'overview',
    target: null,
    overview: null,
    presets: [],
    activity: [],
    activityFilter: 'all',
    patchMode: 'offset',
    mcpConfigMode: 'opencode',
    inspectTab: 'strings',
    targetDetailsLoaded: false,
    mcpTools: [],
};

/* ---------------- helpers ---------------- */

function toast(message, kind = '') {
    const stack = $('#toastStack');
    const node = document.createElement('div');
    node.className = `toast ${kind}`;
    node.textContent = message;
    stack.appendChild(node);
    setTimeout(() => node.remove(), 4200);
}

async function call(fn, ...args) {
    try {
        return await fn(...args);
    } catch (err) {
        toast(typeof err === 'string' ? err : 'Operation failed', 'err');
        return null;
    }
}

function fmtBytes(n) {
    if (n === null || n === undefined) return '—';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function shortHash(hash) {
    if (!hash) return '—';
    return `${hash.slice(0, 12)}…${hash.slice(-8)}`;
}

function hex(n) {
    if (n === null || n === undefined || n === '') return '—';
    const value = typeof n === 'number' ? n : Number(n);
    return Number.isFinite(value) ? `0x${value.toString(16)}` : String(n);
}

function baseName(path) {
    if (!path) return '—';
    const parts = path.split(/[\\/]/);
    return parts[parts.length - 1] || path;
}

function emptyList(container, text) {
    container.replaceChildren();
    const node = document.createElement('div');
    node.className = 'empty';
    node.textContent = text;
    container.appendChild(node);
}

function rowItem(title, sub, meta, actionLabel, onAction) {
    const row = document.createElement('div');
    row.className = 'row-item';
    const main = document.createElement('div');
    main.className = 'row-main';
    const t = document.createElement('span');
    t.className = 'row-title';
    t.textContent = title;
    t.title = title;
    main.appendChild(t);
    if (sub) {
        const s = document.createElement('span');
        s.className = 'row-sub';
        s.textContent = sub;
        s.title = sub;
        main.appendChild(s);
    }
    row.appendChild(main);
    if (meta) {
        const m = document.createElement('span');
        m.className = 'row-meta';
        m.textContent = meta;
        row.appendChild(m);
    }
    if (actionLabel && onAction) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-ghost btn-sm';
        btn.textContent = actionLabel;
        btn.addEventListener('click', onAction);
        row.appendChild(btn);
    }
    return row;
}

function confirmAction(title, body, okLabel = 'CONFIRM') {
    return new Promise((resolve) => {
        const modal = $('#confirmModal');
        $('#confirmTitle').textContent = title;
        $('#confirmBody').textContent = body;
        $('#confirmOk').textContent = okLabel;
        modal.classList.remove('hidden');

        const finish = (value) => {
            modal.classList.add('hidden');
            $('#confirmOk').removeEventListener('click', onOk);
            $('#confirmCancel').removeEventListener('click', onCancel);
            resolve(value);
        };
        const onOk = () => finish(true);
        const onCancel = () => finish(false);
        $('#confirmOk').addEventListener('click', onOk);
        $('#confirmCancel').addEventListener('click', onCancel);
    });
}

async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        toast('Copied to clipboard', 'ok');
    } catch {
        toast('Clipboard unavailable', 'err');
    }
}

/* ---------------- navigation ---------------- */

const PAGE_NAMES = {
    overview: 'OVERVIEW',
    target: 'TARGET',
    inspect: 'INSPECT',
    patch: 'PATCH LAB',
    presets: 'PRESETS',
    mcp: 'MCP BRIDGE',
    activity: 'ACTIVITY',
};

function setPage(page) {
    state.page = page;
    $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.page === page));
    $$('.page').forEach((node) => node.classList.toggle('active', node.id === `page-${page}`));
    $('#pageName').textContent = PAGE_NAMES[page] || page.toUpperCase();
    $('.viewport').scrollTop = 0;
    onPageEntered(page);
}

function onPageEntered(page) {
    if (page === 'target') ensureTargetDetails();
    if (page === 'patch') refreshHistory();
    if (page === 'presets') loadPresets();
    if (page === 'mcp') loadMCP();
    if (page === 'activity') loadActivity();
}

/* ---------------- target ---------------- */

function requireTarget() {
    if (state.target && state.target.loaded) return true;
    toast('Open a PE target first', 'err');
    setPage('target');
    return false;
}

function applyTarget(info) {
    state.target = info;
    state.targetDetailsLoaded = false;
    $('#sectionsTable tbody').replaceChildren();
    $('#directoryList').replaceChildren();
    $('#importList').replaceChildren();
    $('#exportList').replaceChildren();
    renderChrome();
    refreshOverview();
    if (state.page === 'target') ensureTargetDetails();
    if (state.page === 'patch') refreshHistory();
}

async function loadTargetPath(path) {
    if (!path) return;
    const info = await call(LoadTarget, path);
    if (!info || !info.loaded) {
        toast(info && info.error ? info.error : 'Could not load target', 'err');
        return;
    }
    applyTarget(info);
    await call(RememberTarget, path);
    toast(`Loaded ${baseName(path)}`, 'ok');
}

async function openTarget() {
    const info = await call(PickTargetFile);
    if (info && info.loaded) {
        applyTarget(info);
        toast(`Loaded ${baseName(info.path)}`, 'ok');
    } else if (info && info.error) {
        toast(info.error, 'err');
    }
}

async function ensureTargetDetails() {
    if (!state.target || !state.target.loaded) return;
    if (state.targetDetailsLoaded) return;
    state.targetDetailsLoaded = true;
    const path = state.target.path;
    const [sections, dirs, info, managed] = await Promise.all([
        call(ListSections, path),
        call(DataDirectories, path),
        call(BinaryInfo, path),
        call(IsManaged, path),
    ]);
    renderTargetDetails(sections, dirs, info, managed);
}

function renderChrome() {
    const t = state.target;
    const hasTarget = !!(t && t.loaded);
    $('#railTarget').textContent = hasTarget ? baseName(t.path) : 'none';
    $('#railTarget').title = hasTarget ? t.path : 'no target';
    const pill = $('#targetPill');
    pill.classList.toggle('on', hasTarget);
    pill.textContent = hasTarget ? baseName(t.path).toUpperCase() : 'NO TARGET';
    const drop = $('#targetDrop');
    drop.classList.toggle('has-target', hasTarget);
    $('#dropTitle').textContent = hasTarget ? baseName(t.path) : 'No target loaded';
    $('#dropSub').textContent = hasTarget
        ? `${t.arch} · ${fmtBytes(t.size)} · ${shortHash(t.sha256)}`
        : 'Drop a PE file here, or pick one from disk.';
    $('#patchTarget').textContent = hasTarget ? t.path : 'no target';
    $('#targetEmpty').classList.toggle('hidden', hasTarget);
    $('#targetBody').classList.toggle('hidden', !hasTarget);
    if (hasTarget) {
        $('#targetFile').textContent = t.path;
        $('#targetArch').textContent = t.arch || 'unknown';
        $('#targetSha').textContent = t.sha256 || '—';
        $('#targetSize').textContent = fmtBytes(t.size);
        $('#targetSubsystem').textContent = t.subsystem || 'unknown';
        $('#targetEntry').textContent = t.entry_point_rva || '—';
        $('#targetBase').textContent = t.image_base || '—';
    }
}

function renderTargetDetails(sections, dirs, info, managed) {
    const managedEl = $('#targetManaged');
    if (managedEl) managedEl.textContent = managed ? 'CLR / .NET assembly' : 'native PE';

    if (sections && sections.success) {
        const tbody = $('#sectionsTable tbody');
        tbody.replaceChildren();
        sections.sections.forEach((sec) => {
            const tr = document.createElement('tr');
            const flags = [sec.executable ? 'X' : '-', sec.writable ? 'W' : '-', 'R'].join('');
            const cells = [
                [sec.name, 'name'],
                [hex(sec.virtual_address), 'mono'],
                [hex(sec.virtual_size), 'mono'],
                [hex(sec.raw_offset), 'mono'],
                [hex(sec.raw_size), 'mono'],
                [flags, 'mono'],
            ];
            cells.forEach(([text, cls]) => {
                const td = document.createElement('td');
                td.className = cls;
                td.textContent = text;
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
        $('#sectionCount').textContent = `${sections.sections.length} sections`;
    } else {
        $('#sectionCount').textContent = 'unavailable';
    }

    if (dirs && dirs.success) {
        const list = $('#directoryList');
        list.replaceChildren();
        const meaningful = dirs.directories.filter((d) => d.rva !== 0 || d.size !== 0);
        if (meaningful.length === 0) emptyList(list, 'No populated directories.');
        meaningful.forEach((d) => {
            list.appendChild(rowItem(d.name, `RVA ${hex(d.rva)} · size ${hex(d.size)}`));
        });
    } else {
        emptyList($('#directoryList'), 'Directory table unavailable.');
    }

    if (info && info.success) {
        const imports = info.imports || [];
        const exports = info.exports || [];
        $('#importCount').textContent = `${imports.length} DLLs`;
        $('#exportCount').textContent = `${exports.length} exports`;

        const importList = $('#importList');
        importList.replaceChildren();
        if (imports.length === 0) emptyList(importList, 'No imports parsed.');
        imports.forEach((imp) => {
            const fns = imp.functions || [];
            importList.appendChild(rowItem(imp.dll || '(unknown)', `${fns.length} functions`, '', fns.length ? 'VIEW' : null, fns.length ? () => toast(fns.join(', ')) : null));
        });

        const exportList = $('#exportList');
        exportList.replaceChildren();
        if (exports.length === 0) emptyList(exportList, 'No exports parsed.');
        exports.slice(0, 200).forEach((exp) => {
            exportList.appendChild(rowItem(exp.name || '(ordinal)', `ordinal ${exp.ordinal} · ${exp.function_rva || '—'}`));
        });
    } else {
        emptyList($('#importList'), 'Import table unavailable.');
        emptyList($('#exportList'), 'Export table unavailable.');
    }
}

/* ---------------- overview ---------------- */

async function refreshOverview() {
    const data = await call(Overview);
    if (!data) return;
    state.overview = data;
    $('#statVersion').textContent = data.version || '—';
    $('#statTools').textContent = String(data.tool_count || 0);
    $('#statPresets').textContent = String(data.preset_count || 0);
    $('#statCalls').textContent = String((data.mcp && data.mcp.calls) || 0);
    $('#railVersion').textContent = `v${data.version || '?'}`;
    $('#runtimeBackups').textContent = data.backup_dir || '—';
    $('#runtimeBackups').title = data.backup_dir || '';
    $('#runtimeAudit').textContent = data.audit_log || '—';
    $('#runtimeAudit').title = data.audit_log || '';
    $('#runtimeEndpoint').textContent = (data.mcp && data.mcp.endpoint) || '—';
    renderRecent(data.recent || []);
    renderOverviewActivity();
    syncMCPStatus(data.mcp);
}

function renderRecent(entries) {
    const list = $('#recentList');
    list.replaceChildren();
    if (!entries.length) {
        emptyList(list, 'Nothing loaded yet.');
        return;
    }
    entries.forEach((entry) => {
        const sub = `${fmtBytes(entry.size)} · ${entry.exists ? shortHash(entry.sha256) : 'file missing'}`;
        list.appendChild(rowItem(baseName(entry.path), sub, entry.exists ? 'OPEN' : 'GONE', entry.exists ? 'LOAD' : null, entry.exists ? () => loadTargetPath(entry.path) : null));
    });
}

function renderOverviewActivity() {
    const list = $('#overviewActivity');
    const latest = state.activity.slice().reverse().slice(0, 7);
    list.replaceChildren();
    if (!latest.length) {
        emptyList(list, 'No activity yet.');
        return;
    }
    latest.forEach((entry) => {
        const line = document.createElement('div');
        line.className = 'activity-line';
        const time = document.createElement('span');
        time.className = 'act-time';
        time.textContent = entry.time || '';
        const src = document.createElement('span');
        src.className = 'act-src';
        src.textContent = entry.source || '—';
        const detail = document.createElement('span');
        detail.className = 'act-detail';
        detail.textContent = `${entry.tool || ''} ${entry.detail || ''}`.trim();
        detail.title = detail.textContent;
        const ok = document.createElement('span');
        ok.className = entry.ok ? 'act-ok' : 'act-err';
        ok.textContent = entry.ok ? 'OK' : 'ERR';
        line.append(time, src, detail, ok);
        list.appendChild(line);
    });
}

/* ---------------- activity ---------------- */

async function loadActivity() {
    const entries = await call(GetActivity);
    if (entries === null) return;
    state.activity = entries || [];
    renderActivityTable();
    renderOverviewActivity();
}

function renderActivityTable() {
    const tbody = $('#activityTable tbody');
    tbody.replaceChildren();
    const rows = state.activity.slice().reverse().filter((e) => {
        if (state.activityFilter === 'all') return true;
        return (e.source || '').toLowerCase() === state.activityFilter;
    });
    if (!rows.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 5;
        td.className = 'empty';
        td.textContent = 'No matching activity.';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    rows.forEach((entry) => {
        const tr = document.createElement('tr');
        const values = [
            [entry.time, 'mono'],
            [entry.source, 'mono'],
            [entry.tool, 'mono'],
            [entry.detail, ''],
            [entry.ok ? 'OK' : 'ERR', entry.ok ? 'mono' : 'mono'],
        ];
        values.forEach(([text, cls]) => {
            const td = document.createElement('td');
            td.className = cls;
            td.textContent = text || '';
            if (cls === '' && text) td.title = text;
            if (text === 'ERR') td.style.color = 'var(--red)';
            if (text === 'OK') td.style.color = 'var(--green)';
            tr.appendChild(td);
        });
        tbody.appendChild(tr);
    });
}

/* ---------------- inspect ---------------- */

function useOffsetString(offset) {
    const value = typeof offset === 'number' ? `0x${offset.toString(16)}` : String(offset);
    $('#patchOffset').value = value;
    setPage('patch');
    toast(`Offset ${value} staged in patch lab`);
}

async function runStringSearch(event) {
    event.preventDefault();
    if (!requireTarget()) return;
    const query = $('#inputString').value.trim();
    if (!query) return;
    const res = await call(FindString, state.target.path, query);
    const list = $('#stringResults');
    list.replaceChildren();
    if (!res || !res.success) {
        $('#stringMeta').textContent = (res && res.error) || 'Search failed';
        emptyList(list, 'No results.');
        return;
    }
    $('#stringMeta').textContent = `${res.count} match${res.count === 1 ? '' : 'es'} for “${query}”`;
    if (!res.matches.length) {
        emptyList(list, 'No matches.');
        return;
    }
    res.matches.slice(0, 300).forEach((m) => {
        list.appendChild(rowItem(m.text || query, `${m.encoding} · ${hex(m.offset)}`, '', 'USE', () => useOffsetString(m.offset)));
    });
}

async function runPatternSearch(event) {
    event.preventDefault();
    if (!requireTarget()) return;
    const pattern = $('#inputPattern').value.trim();
    if (!pattern) return;
    const res = await call(FindPattern, state.target.path, pattern);
    const list = $('#patternResults');
    list.replaceChildren();
    if (!res || !res.success) {
        $('#patternMeta').textContent = (res && res.error) || 'Scan failed';
        emptyList(list, 'No results.');
        return;
    }
    $('#patternMeta').textContent = `${res.count} match${res.count === 1 ? '' : 'es'}`;
    if (!res.matches.length) {
        emptyList(list, 'No matches.');
        return;
    }
    res.matches.slice(0, 300).forEach((m) => {
        list.appendChild(rowItem(m.bytes || pattern, `file offset ${m.file_offset || hex(m.offset)}`, '', 'USE', () => useOffsetString(m.file_offset || m.offset)));
    });
}

async function runDisasm(event) {
    event.preventDefault();
    if (!requireTarget()) return;
    const offset = $('#inputDisasmOffset').value.trim();
    const count = Number($('#inputDisasmCount').value) || 24;
    if (!offset) {
        toast('Enter a file offset', 'err');
        return;
    }
    const res = await call(Disassemble, state.target.path, offset, count);
    const list = $('#disasmResults');
    list.replaceChildren();
    if (!res || !res.success) {
        emptyList(list, (res && res.error) || 'Decode failed.');
        return;
    }
    if (!res.instructions.length) {
        emptyList(list, 'No instructions decoded.');
        return;
    }
    res.instructions.forEach((ins) => {
        list.appendChild(rowItem(`${hex(ins.offset)}  ${ins.mnemonic || ''}`, ins.bytes || '', `${ins.length} B`));
    });
}

async function runCaveSearch(event) {
    event.preventDefault();
    if (!requireTarget()) return;
    const min = Number($('#inputCaveMin').value) || 64;
    const res = await call(FindCodeCaves, state.target.path, min);
    const list = $('#caveResults');
    list.replaceChildren();
    if (!res || !res.success) {
        $('#caveMeta').textContent = (res && res.error) || 'Scan failed';
        emptyList(list, 'No results.');
        return;
    }
    $('#caveMeta').textContent = `${res.count} cave${res.count === 1 ? '' : 's'} of at least ${min} bytes`;
    if (!res.caves.length) {
        emptyList(list, 'No caves found.');
        return;
    }
    res.caves.slice(0, 300).forEach((c) => {
        list.appendChild(rowItem(`${c.section} · ${c.size} bytes`, `file ${c.file_offset} · rva ${c.rva} · fill ${c.fill}`, '', 'USE', () => useOffsetString(c.file_offset)));
    });
}

/* ---------------- patch ---------------- */

async function previewPatch() {
    if (!requireTarget()) return;
    const offset = $('#patchOffset').value.trim();
    const bytes = $('#patchBytes').value.trim();
    if (!offset || !bytes) {
        toast('Offset and bytes are required', 'err');
        return;
    }
    const res = await call(PreviewPatch, state.target.path, offset, bytes);
    const strip = $('#patchPreview');
    if (!res || !res.success) {
        strip.classList.add('hidden');
        toast((res && res.error) || 'Preview failed', 'err');
        return;
    }
    strip.classList.remove('hidden');
    $('#previewOriginal').textContent = res.original || '—';
    $('#previewNew').textContent = res.new || '—';
}

async function applyPatch(event) {
    event.preventDefault();
    if (!requireTarget()) return;
    const offset = $('#patchOffset').value.trim();
    const bytes = $('#patchBytes').value.trim();
    const expect = $('#patchExpect').value.trim();
    if (!offset || !bytes) {
        toast('Offset and bytes are required', 'err');
        return;
    }
    const preview = await call(PreviewPatch, state.target.path, offset, bytes);
    if (!preview || !preview.success) {
        toast((preview && preview.error) || 'Patch is not valid', 'err');
        return;
    }
    if (expect && String(preview.original).toLowerCase() !== expect.replace(/\s+/g, '').toLowerCase()) {
        const ok = await confirmAction('Expected bytes mismatch', `Current content is ${preview.original}, but expected ${expect}. Apply anyway?`, 'APPLY ANYWAY');
        if (!ok) return;
    } else {
        const ok = await confirmAction(
            'Apply patch',
            `Write ${preview.length} bytes at ${offset} in ${baseName(state.target.path)}? A restore point and backup are created first.`,
            'APPLY'
        );
        if (!ok) return;
    }

    const result = state.patchMode === 'rva'
        ? await call(ApplyPatchRVA, state.target.path, offset, bytes, expect)
        : await call(ApplyPatch, state.target.path, offset, bytes);

    showPatchResult(result);
    if (result && result.success) {
        toast(`Patched ${result.patched_bytes} byte(s)`, 'ok');
        await reloadTargetFingerprint();
        await refreshHistory();
        refreshOverview();
    }
}

function showPatchResult(result) {
    const box = $('#patchResult');
    if (!result) {
        box.classList.add('hidden');
        return;
    }
    const ok = !!result.success;
    box.className = `result-box ${ok ? 'ok' : 'err'}`;
    box.textContent = ok
        ? `OK · ${result.message || 'Patch applied'}\noffset ${hex(result.patched_offset)} · ${result.patched_bytes} byte(s)\nnew sha256 ${result.new_hash || '—'}`
        : `FAILED · ${result.message || result.error || 'Patch failed'}`;
}

async function reloadTargetFingerprint() {
    if (!state.target) return;
    const info = await call(LoadTarget, state.target.path);
    if (info && info.loaded) {
        state.target = info;
        renderChrome();
    }
}

async function refreshHistory() {
    if (!state.target || !state.target.loaded) {
        emptyList($('#historyList'), 'No target loaded.');
        return;
    }
    const res = await call(PatchHistory, state.target.path);
    const list = $('#historyList');
    list.replaceChildren();
    if (!res || !res.success) {
        emptyList(list, (res && res.error) || 'No history.');
        return;
    }
    if (!res.entries || !res.entries.length) {
        emptyList(list, 'No snapshots recorded for this target.');
        return;
    }
    res.entries.slice().reverse().forEach((entry) => {
        list.appendChild(rowItem(`Snapshot #${entry.sequence}`, `${shortHash(entry.hash)} · ${fmtBytes(entry.size)}`, '', 'UNDO', async () => {
            const ok = await confirmAction('Restore snapshot', `Restore snapshot #${entry.sequence}? Current bytes are snapshotted first.`, 'RESTORE');
            if (!ok) return;
            await doUndo();
        }));
    });
}

async function doUndo() {
    if (!requireTarget()) return;
    const res = await call(UndoLast, state.target.path);
    if (res && !res.error) {
        toast('Last patch undone', 'ok');
        await reloadTargetFingerprint();
        await refreshHistory();
        refreshOverview();
    } else {
        toast((res && res.error) || 'Undo failed', 'err');
    }
}

async function doRollback() {
    if (!requireTarget()) return;
    const ok = await confirmAction('Full rollback', `Restore the original backed-up bytes for ${baseName(state.target.path)}? All patches on this target are reverted.`, 'ROLLBACK');
    if (!ok) return;
    const res = await call(Rollback, state.target.path);
    if (res && !res.error) {
        toast('Target restored from backup', 'ok');
        await reloadTargetFingerprint();
        await refreshHistory();
        refreshOverview();
    } else {
        toast((res && res.error) || 'Rollback failed', 'err');
    }
}

async function applyTransform(kind) {
    if (!requireTarget()) return;
    const offset = $('#patchOffset').value.trim();
    if (!offset) {
        toast('Stage an offset in the patch field first', 'err');
        return;
    }
    const labels = {
        nop: ['NOP call', NopCall],
        branch: ['Invert branch', InvertBranch],
        ret1: ['Force return true', ForceReturnTrue],
        ret0: ['Force return false', ForceReturnFalse],
    };
    const [label, fn] = labels[kind];
    const ok = await confirmAction(label, `Apply “${label}” at ${offset} on ${baseName(state.target.path)}? A restore point is created first.`, 'APPLY');
    if (!ok) return;
    const res = await call(fn, state.target.path, offset);
    showPatchResult(res);
    if (res && res.success) {
        toast(`${label} applied`, 'ok');
        await reloadTargetFingerprint();
        await refreshHistory();
        refreshOverview();
    }
}

/* ---------------- presets ---------------- */

async function loadPresets() {
    const presets = await call(ListPresets);
    if (!presets) return;
    state.presets = presets;
    const grid = $('#presetGrid');
    grid.replaceChildren();
    presets.forEach((preset) => {
        const card = document.createElement('div');
        card.className = 'preset-card';
        const title = document.createElement('h3');
        title.textContent = preset.name;
        const desc = document.createElement('p');
        desc.textContent = preset.description;
        const outcome = document.createElement('span');
        outcome.className = 'preset-outcome';
        outcome.textContent = preset.outcome || '';
        const actions = document.createElement('div');
        actions.className = 'preset-actions';

        const scan = document.createElement('button');
        scan.type = 'button';
        scan.className = 'btn btn-ghost btn-sm';
        scan.textContent = 'SCAN';
        scan.addEventListener('click', () => runPreset(preset.name, false));

        const apply = document.createElement('button');
        apply.type = 'button';
        apply.className = 'btn btn-accent btn-sm';
        apply.textContent = 'APPLY';
        apply.addEventListener('click', () => runPreset(preset.name, true));

        actions.append(scan, apply);
        card.append(title, desc, outcome, actions);
        grid.appendChild(card);
    });
}

async function runPreset(name, apply) {
    if (!requireTarget()) return;
    if (apply) {
        const ok = await confirmAction('Apply preset', `Run “${name}” on ${baseName(state.target.path)}? The plan is reversible and backup-protected.`, 'APPLY PRESET');
        if (!ok) return;
    }
    toast(`Running ${name}…`);
    const res = await call(ApplyPreset, state.target.path, name, apply);
    if (!res || res.error) {
        toast((res && res.error) || 'Preset failed', 'err');
        return;
    }
    const gatePanel = $('#gatePanel');
    gatePanel.classList.remove('hidden');
    $('#gateNote').textContent = `${name} · ${res.findings ? res.findings.length : 0} finding(s) · ${res.applied ? 'applied' : 'preview only'}`;
    const list = $('#gateList');
    list.replaceChildren();
    (res.findings || []).forEach((f) => {
        list.appendChild(rowItem(`${f.category} · ${f.evidence}`, `${f.section || '—'} · ${f.file_offset || '—'} · ${f.rva || '—'}`, f.suggestion ? 'TIP' : '', f.file_offset ? 'OFFSET' : null, f.file_offset ? () => useOffsetString(f.file_offset) : null));
    });
    if (!res.findings || !res.findings.length) emptyList(list, 'No findings for this preset.');
    if (res.applied) {
        toast(`Preset applied · ${res.patched_bytes} bytes`, 'ok');
        await reloadTargetFingerprint();
        refreshOverview();
    } else {
        toast('Preset scanned — review findings', 'ok');
    }
}

async function scanGates() {
    if (!requireTarget()) return;
    const res = await call(InspectPurchaseGates, state.target.path);
    const gatePanel = $('#gatePanel');
    gatePanel.classList.remove('hidden');
    const list = $('#gateList');
    list.replaceChildren();
    if (!res || !res.success) {
        $('#gateNote').textContent = (res && res.error) || 'Scan failed';
        emptyList(list, 'No findings.');
        return;
    }
    $('#gateNote').textContent = `${res.findings.length} gate finding(s) · categories: ${(res.categories || []).join(', ') || '—'}`;
    if (!res.findings.length) {
        emptyList(list, 'No purchase gates found.');
        return;
    }
    res.findings.forEach((f) => {
        list.appendChild(rowItem(`${f.category} · ${f.evidence}`, `${f.section || '—'} · ${f.file_offset || '—'} · ${f.rva || '—'}`, f.suggestion ? 'TIP' : '', f.file_offset ? 'OFFSET' : null, f.file_offset ? () => useOffsetString(f.file_offset) : null));
    });
}

/* ---------------- MCP ---------------- */

function syncMCPStatus(status) {
    if (!status) return;
    const pill = $('#mcpPill');
    pill.classList.toggle('on', !!status.running);
    pill.textContent = status.running ? `MCP :${status.port}` : 'MCP OFF';
    $('#mcpBadge').textContent = status.running ? 'ONLINE' : 'OFF';
    $('#mcpBadge').className = `badge ${status.running ? 'ok' : 'off'}`;
    $('#mcpEndpoint').textContent = status.endpoint || '—';
    $('#mcpCalls').textContent = String(status.calls || 0);
    $('#statCalls').textContent = String(status.calls || 0);
    if (document.activeElement !== $('#mcpPort') && status.port) {
        $('#mcpPort').value = status.port;
    }
}

async function loadMCP() {
    const status = await call(MCPStatus);
    if (status) syncMCPStatus(status);
    if (!state.mcpTools.length) {
        const tools = await call(ListMCPTools);
        state.mcpTools = tools || [];
        renderToolGrid();
    }
    renderMCPConfig();
}

function renderToolGrid() {
    const grid = $('#toolGrid');
    grid.replaceChildren();
    $('#toolCount').textContent = `${state.mcpTools.length} tools`;
    if (!state.mcpTools.length) {
        emptyList(grid, 'No tools advertised.');
        return;
    }
    state.mcpTools.forEach((tool) => {
        const chip = document.createElement('div');
        chip.className = 'tool-chip';
        const name = document.createElement('code');
        name.textContent = tool.name;
        const desc = document.createElement('span');
        desc.textContent = tool.description || '';
        desc.title = tool.description || '';
        chip.append(name, desc);
        grid.appendChild(chip);
    });
}

async function renderMCPConfig() {
    const cfg = state.mcpConfigMode === 'claude'
        ? await call(EmitClaudeConfig)
        : await call(EmitOpenCodeConfig);
    $('#mcpConfig').textContent = cfg ? JSON.stringify(cfg.config, null, 2) : '—';
}

async function startMCP() {
    const port = Number($('#mcpPort').value) || 7788;
    const status = await call(StartMCP, port);
    if (status) {
        syncMCPStatus(status);
        toast(status.running ? `Bridge listening on ${status.endpoint}` : 'Bridge failed to start', status.running ? 'ok' : 'err');
    }
}

async function stopMCP() {
    const status = await call(StopMCP);
    if (status) {
        syncMCPStatus(status);
        toast('Bridge stopped');
    }
}

/* ---------------- wiring ---------------- */

function wireEvents() {
    $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => setPage(btn.dataset.page)));
    $$('[data-goto]').forEach((btn) => btn.addEventListener('click', () => setPage(btn.dataset.goto)));
    $('#targetPill').addEventListener('click', () => setPage('target'));
    $('#mcpPill').addEventListener('click', () => setPage('mcp'));

    ['#btnOpenTop', '#btnOpenOverview', '#btnOpenTargetPage'].forEach((sel) => {
        const node = $(sel);
        if (node) node.addEventListener('click', openTarget);
    });
    $('#btnBrowseDrop').addEventListener('click', openTarget);
    $('#btnForgetRecent').addEventListener('click', async () => {
        const ok = await confirmAction('Clear recent targets', 'Remove all entries from the recent list? Target files are not modified.', 'CLEAR');
        if (!ok) return;
        await call(ForgetRecentTargets);
        refreshOverview();
    });
    $('#btnOpenBackups').addEventListener('click', () => call(OpenBackupFolder));
    $('#btnRevealTarget').addEventListener('click', () => {
        if (state.target) call(OpenInExplorer, state.target.path);
    });
    $('#btnReloadTarget').addEventListener('click', async () => {
        if (!state.target) return;
        state.targetDetailsLoaded = false;
        await reloadTargetFingerprint();
        await ensureTargetDetails();
        toast('Target re-read', 'ok');
    });

    $('#inspectTabs').addEventListener('click', (event) => {
        const tab = event.target.closest('[data-inspect]');
        if (!tab) return;
        state.inspectTab = tab.dataset.inspect;
        $$('#inspectTabs .tab').forEach((node) => node.classList.toggle('active', node === tab));
        $$('.inspect-panel').forEach((panel) => panel.classList.toggle('active', panel.id === `inspect-${state.inspectTab}`));
    });
    $('#formString').addEventListener('submit', runStringSearch);
    $('#formPattern').addEventListener('submit', runPatternSearch);
    $('#formDisasm').addEventListener('submit', runDisasm);
    $('#formCaves').addEventListener('submit', runCaveSearch);

    $('#segOffset').addEventListener('click', () => {
        state.patchMode = 'offset';
        $('#segOffset').classList.add('active');
        $('#segRva').classList.remove('active');
    });
    $('#segRva').addEventListener('click', () => {
        state.patchMode = 'rva';
        $('#segRva').classList.add('active');
        $('#segOffset').classList.remove('active');
    });
    $('#btnPreviewPatch').addEventListener('click', previewPatch);
    $('#formPatch').addEventListener('submit', applyPatch);
    $('#btnUndo').addEventListener('click', doUndo);
    $('#btnRollback').addEventListener('click', doRollback);
    $('#btnRefreshHistory').addEventListener('click', refreshHistory);

    $$('[data-transform]').forEach((btn) => {
        btn.addEventListener('click', () => applyTransform(btn.dataset.transform));
    });

    $('#btnGateScan').addEventListener('click', scanGates);

    $('#btnMcpStart').addEventListener('click', startMCP);
    $('#btnMcpStop').addEventListener('click', stopMCP);
    $('#btnCopyEndpoint').addEventListener('click', () => copyText($('#mcpEndpoint').textContent));
    $('#btnCopyConfig').addEventListener('click', () => copyText($('#mcpConfig').textContent));
    $('#segOpenCode').addEventListener('click', () => {
        state.mcpConfigMode = 'opencode';
        $('#segOpenCode').classList.add('active');
        $('#segClaude').classList.remove('active');
        renderMCPConfig();
    });
    $('#segClaude').addEventListener('click', () => {
        state.mcpConfigMode = 'claude';
        $('#segClaude').classList.add('active');
        $('#segOpenCode').classList.remove('active');
        renderMCPConfig();
    });

    $('#activityFilters').addEventListener('click', (event) => {
        const tab = event.target.closest('[data-source]');
        if (!tab) return;
        state.activityFilter = tab.dataset.source;
        $$('#activityFilters .tab').forEach((node) => node.classList.toggle('active', node === tab));
        renderActivityTable();
    });
    $('#btnRefreshActivity').addEventListener('click', loadActivity);

    const drop = $('#targetDrop');
    ['dragenter', 'dragover'].forEach((evt) => drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.add('wails-drop-target-active'); }));
    ['dragleave', 'drop'].forEach((evt) => drop.addEventListener(evt, () => drop.classList.remove('wails-drop-target-active')));

    OnFileDrop((_x, _y, paths) => {
        if (paths && paths.length) loadTargetPath(paths[0]);
    }, false);

    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') $('#confirmModal').classList.add('hidden');
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'o') {
            event.preventDefault();
            openTarget();
        }
    });
}

/* ---------------- boot ---------------- */

async function boot() {
    wireEvents();
    const [info] = await Promise.all([call(AppInfo), refreshOverview(), loadActivity(), loadPresets()]);
    if (info && info.version) $('#railVersion').textContent = `v${info.version}`;
    await loadMCP();
    setInterval(async () => {
        const status = await call(MCPStatus);
        if (status) syncMCPStatus(status);
        if (state.page === 'activity' || state.page === 'overview') await loadActivity();
    }, 5000);
}

boot();
