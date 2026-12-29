(function () {
  var userEl = document.getElementById('o2-user');
  try {
    var user = localStorage.getItem('o2oa_user');
    if (user && userEl) userEl.textContent = user;
  } catch (e) {}
  var status = document.getElementById('o2-assistant-status');
  var btn = document.getElementById('o2-assistant-check');
  var endpointEl = document.getElementById('o2-mcp-endpoint');
  function check() {
    if (status) status.textContent = '正在读取智能办公助手配置…';
    fetch('/x_ai_assistant_assemble_control/jaxrs/assistant/config', {cache: 'no-store'})
      .then(function (r) { return r.json(); })
      .then(function (d) {
        var data = (d && d.data) || {};
        var mcp = data.mcp || {};
        if (endpointEl && mcp.endpoint) endpointEl.textContent = mcp.endpoint;
        if (status) status.textContent = JSON.stringify({
          service: data.name || 'O2OA 智能办公助手',
          status: data.enabled ? 'ready' : 'disabled',
          transport: data.transport || 'http-jsonrpc',
          endpoint: mcp.endpoint || '/x_ai_assistant_assemble_control/jaxrs/assistant/mcp',
          tools: data.tools || []
        }, null, 2);
      })
      .catch(function () {
        if (status) status.textContent = '智能办公助手服务未响应';
      });
  }
  if (btn) btn.addEventListener('click', check);
  check();
})();
