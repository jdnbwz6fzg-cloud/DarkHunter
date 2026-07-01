/*
 * @Project : DarkHunter
 * @File    : webui/static/js/jobs_ws.js
 * @Author  : darkhunter-team
 * @Time    : 2026-07-01
 * @脚本说明: WebSocket 客户端 — 连接 /ws/jobs/{id} 接收进度事件.
 *
 * 设计要点:
 *   - 浏览器原生 WebSocket, 不引外部库 (sockjs / ws-client).
 *   - onMessage 回调收到 ProgressEvent {type, timestamp, data}:
 *       type ∈ {'snapshot', 'progress', 'log', 'done', 'error'}.
 *   - done/error 事件 5s 后自动 close, 跟 server 端 _DONE_KEEPALIVE_SECONDS 对齐.
 *   - 错误仅 console.error, 不抛异常破坏 UI (避免 htmx swap 失败).
 */

(function(global) {
    'use strict';

    function connectJobWs(jobId, onMessage) {
        if (!jobId) {
            console.error('connectJobWs: jobId is required');
            return null;
        }
        var proto = (location.protocol === 'https:') ? 'wss:' : 'ws:';
        var url = proto + '//' + location.host + '/ws/jobs/' + encodeURIComponent(jobId);
        var ws;
        try {
            ws = new WebSocket(url);
        } catch (e) {
            console.error('WebSocket 创建失败:', e);
            return null;
        }

        ws.onopen = function() {
            // server 端会主动 push snapshot, 客户端无需 ping.
        };

        ws.onmessage = function(e) {
            var ev;
            try {
                ev = JSON.parse(e.data);
            } catch (err) {
                console.warn('WS 帧解析失败:', err);
                return;
            }
            try {
                if (typeof onMessage === 'function') {
                    onMessage(ev);
                }
            } catch (err) {
                console.error('onMessage 回调异常:', err);
            }
            // done / error 之后 5s 自动关闭 (跟 server 5s keepalive 对齐).
            if (ev && (ev.type === 'done' || ev.type === 'error')) {
                setTimeout(function() {
                    try { ws.close(); } catch (e) { /* ignore */ }
                }, 5000);
            }
        };

        ws.onerror = function(e) {
            console.error('WS 错误:', e);
        };

        ws.onclose = function(e) {
            // 1008 = Policy Violation (id 不存在, server 主动 close).
            if (e && e.code === 1008) {
                console.warn('WS 1008: 任务 id 不存在');
            }
        };

        return ws;
    }

    global.connectJobWs = connectJobWs;

    // === Bug #14 兜底: HTMX form-urlencoded → JSON ===
    // htmx 默认 hx-post 把 form 编码成 application/x-www-form-urlencoded,
    // 但 /api/v1/jobs 是 FastAPI Pydantic 端点, 期望 application/json body.
    // htmx 的 configRequest 阶段对 parameters 的修改不可靠 (htmx 1.x
    // 会忽略后期修改, 仍走 form 序列化), 所以直接拦 form submit, 阻止
    // htmx 默认行为, 用 fetch 发 JSON. 触发自定义 'jobform:submitted' 事件
    // 让内联脚本 (jobs/new.html) 接管跳转/错误展示.
    function setupJobFormBridge() {
        var form = document.getElementById('job-form');
        if (!form || form.__jobFormBridge) return;
        form.__jobFormBridge = true;
        form.addEventListener('submit', function(evt) {
            evt.preventDefault();
            evt.stopPropagation();
            try {
                // 1. 收集 form 字段
                var tool = null;
                var args = [];
                var fields = form.querySelectorAll('input, select, textarea');
                fields.forEach(function(el) {
                    if (!el.name) return;
                    var v = el.value;
                    if (el.type === 'checkbox') {
                        if (el.checked) {
                            // bool flag: -name (argparse action='store_true')
                            args.push('-' + el.name);
                        }
                        return;
                    }
                    if (v === '' || v == null) return;
                    if (el.name === 'tool') { tool = String(v); return; }
                    // 短选项 (1 字符) 用 -x, 长选项用 --xxx
                    var prefix = el.name.length === 1 ? '-' : '--';
                    args.push(prefix + el.name);
                    args.push(String(v));
                });
                // 2. 用 fetch 发 JSON
                fetch('/api/v1/jobs', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ tool: tool || 'scan-port', args: args })
                }).then(function(r) {
                    return r.text().then(function(text) {
                        return { status: r.status, body: text, contentType: r.headers.get('Content-Type') };
                    });
                }).then(function(res) {
                    // 3. 派发自定义事件让 new.html 内联脚本处理跳转/错误
                    var evt2 = new CustomEvent('jobform:submitted', { detail: res });
                    document.body.dispatchEvent(evt2);
                }).catch(function(err) {
                    var evt2 = new CustomEvent('jobform:submitted', {
                        detail: { status: 0, body: 'NETWORK_ERROR: ' + err.message }
                    });
                    document.body.dispatchEvent(evt2);
                });
            } catch (e) {
                console.warn('job-form bridge 异常:', e);
            }
        }, true);  // capture phase, 先于 htmx
    }

    // 兼容 #job-form 动态创建的场景: 监听 DOM 变化
    function watchJobForm() {
        if (document.getElementById('job-form')) {
            setupJobFormBridge();
        } else {
            // 短轮询, 简单可靠 (表单只在 /jobs/new 出现, 成本低)
            var tries = 0;
            var iv = setInterval(function() {
                if (document.getElementById('job-form')) {
                    clearInterval(iv);
                    setupJobFormBridge();
                } else if (++tries > 50) { clearInterval(iv); }
            }, 100);
        }
    }

    // DOM ready 后挂桥 (htmx.min.js 是 defer, 已先加载)
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', watchJobForm);
    } else {
        watchJobForm();
    }
})(typeof window !== 'undefined' ? window : globalThis);