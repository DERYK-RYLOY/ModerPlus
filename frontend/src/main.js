import { StartMCP, StopMCP, MCPStatus, GetActivity, AppInfo } from '../wailsjs/go/main/App';

const node = (id) => document.getElementById(id);

function refreshStatus() {
    MCPStatus().then((status) => {
        const running = !!(status && status.running);
        node('mcpDot').classList.toggle('on', running);
        node('mcpStateText').textContent = running ? 'ON' : 'OFF';
        node('mcpEndpoint').textContent = running ? status.endpoint : '-';
        node('mcpCalls').textContent = status ? String(status.calls) : '0';
        node('appVersion').textContent = status && status.version ? status.version : '';
    }).catch(() => {
        node('mcpStateText').textContent = 'ERR';
    });
}

function refreshLog() {
    GetActivity().then((entries) => {
        const log = node('activityFeed');
        log.replaceChildren();
        if (!entries || entries.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'mp-empty';
            empty.textContent = 'no activity';
            log.appendChild(empty);
            return;
        }
        entries.slice().reverse().forEach((entry) => {
            const row = document.createElement('div');
            row.className = 'mp-activity-row';
            const time = document.createElement('span');
            time.className = 'mp-activity-time';
            time.textContent = entry.time || '';
            const tool = document.createElement('span');
            tool.className = 'mp-activity-tool';
            tool.textContent = entry.tool || '';
            const detail = document.createElement('span');
            detail.className = 'mp-activity-detail';
            detail.textContent = entry.detail || '';
            const result = document.createElement('span');
            result.className = entry.ok ? 'mp-activity-ok' : 'mp-activity-fail';
            result.textContent = entry.ok ? 'OK' : 'ERR';
            row.append(time, tool, detail, result);
            log.appendChild(row);
        });
    }).catch(() => {});
}

node('btnStartMCP').addEventListener('click', () => {
    StartMCP(7788).then(() => { refreshStatus(); refreshLog(); }).catch(() => {});
});

node('btnStopMCP').addEventListener('click', () => {
    StopMCP().then(() => { refreshStatus(); refreshLog(); }).catch(() => {});
});

node('btnRefreshActivity').addEventListener('click', refreshLog);

AppInfo().then((info) => {
    if (info && info.version) node('appVersion').textContent = info.version;
}).catch(() => {});

refreshStatus();
refreshLog();
setInterval(refreshLog, 2000);
