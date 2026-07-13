# Cancel 按钮锚点 (A/B 集成)

Cancel 按钮在 `webui/templates/jobs/detail.html` 的 page-header-actions 块内, `id="cancel-btn"`。
配套 JS 在同文件底部的 `<script>` 块。
**Subagent B 改 detail.html 时不要动 id="cancel-btn" 行附近 5 行内, 不要动内联 JS handler 函数 (button click listener 整段)。**

模板 jobs_ws.js B 也只动 setupJobFormBridge 区 (84-136), 不要触碰 onMessage 区。