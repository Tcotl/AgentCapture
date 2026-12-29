(function () {
  var form = document.getElementById('login-form');
  var err = document.getElementById('login-error');
  var btn = document.getElementById('login-btn');
  if (!form) return;
  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var credential = (document.getElementById('credential') || {}).value || '';
    var password = (document.getElementById('password') || {}).value || '';
    if (!credential || !password) {
      err.textContent = '请输入用户名和密码';
      return;
    }
    err.textContent = '';
    btn.disabled = true;
    btn.textContent = '登录中…';
    fetch('/x_organization_assemble_authentication/jaxrs/authentication', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({credential: credential, password: password})
    }).then(function (r) {
      return r.json().then(function (d) { return {ok: r.ok, d: d || {}}; });
    }).then(function (res) {
      if (res.d && res.d.type === 'success' && res.d.data && res.d.data.token) {
        try {
          localStorage.setItem('o2oa_token', res.d.data.token);
          localStorage.setItem('o2oa_user', res.d.data.name || credential);
        } catch (e) {}
        window.location.href = '/x_desktop/portal.html';
        return;
      }
      err.textContent = (res.d && res.d.message) || '用户名或密码错误';
      btn.disabled = false;
      btn.textContent = '登 录';
    }).catch(function () {
      err.textContent = '服务暂时不可用，请稍后重试';
      btn.disabled = false;
      btn.textContent = '登 录';
    });
  });
})();
