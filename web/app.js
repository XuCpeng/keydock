'use strict';
const $ = (id) => document.getElementById(id);
let en = !navigator.language.startsWith('zh'),
  token = '',
  state,
  change,
  loadedAt;
window.addEventListener('pageshow', (event) => {
  if (event.persisted) location.reload();
});
const t = (zh, english) => (en ? english : zh);
const el = (tag, text, css) => {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (css) n.className = css;
  return n;
};
function locale() {
  document.documentElement.lang = en ? 'en' : 'zh-CN';
  document.querySelectorAll('[data-en]').forEach((n) => {
    n.dataset.zh ??= n.textContent;
    n.textContent = t(n.dataset.zh, n.dataset.en);
  });
  $('lang').textContent = t('EN', '中文');
  if (state) draw();
}
$('lang').onclick = () => {
  en = !en;
  locale();
};
$('logout').onclick = () => location.reload();
function message(text = '') {
  $('msg').textContent = text;
  $('msg').hidden = !text;
}
async function request(path, body) {
  const r = await fetch('/v1/' + path, {
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    method: body ? 'PUT' : 'GET',
    body: body ? JSON.stringify(body) : undefined,
    redirect: 'error',
  });
  if (!r.ok)
    throw Error(
      {
        401: t('令牌无效', 'Invalid token'),
        409: t('草稿已变化，请刷新后重试', 'Draft changed. Refresh and try again.'),
        422: t('检查名称、公钥、重复项和账户绑定', 'Check names, keys, duplicates and bindings.'),
      }[r.status] || 'HTTP ' + r.status,
    );
  return r.json();
}
async function refresh() {
  if ($('dialog').open || $('refresh').disabled) return;
  $('refresh').disabled = true;
  $('login').querySelector('button').disabled = true;
  try {
    const previous = state?.draft;
    const next = await request('state');
    // An editor can open, save and close while this request is in flight.
    if ($('dialog').open || $('save').disabled || state?.draft !== previous) return;
    // Target IDs such as "constructor" are valid. Only actual receipts count.
    next.reports = Object.assign(Object.create(null), next.reports);
    state = next;
    loadedAt = Date.now();
    $('gate').hidden = true;
    $('logout').hidden = $('console').hidden = false;
    message();
    draw();
  } catch (e) {
    message(e.message);
  } finally {
    $('refresh').disabled = false;
    $('login').querySelector('button').disabled = false;
  }
}
$('refresh').onclick = refresh;
$('login').onsubmit = (e) => {
  e.preventDefault();
  token = $('token').value.trim();
  $('token').value = '';
  if (!/^[a-f0-9]{64}$/.test(token))
    return message(t('请输入管理令牌', 'Expected an administrator token'));
  refresh();
};
const when = (s) => new Date(s * 1000).toLocaleString();
async function fingerprint(key, n) {
  const bytes = Uint8Array.from(atob(key.split(' ')[1]), (c) => c.charCodeAt(0));
  const sha = await crypto.subtle.digest('SHA-256', bytes);
  n.textContent = 'SHA256:' + btoa(String.fromCharCode(...new Uint8Array(sha))).replace(/=+$/, '');
}
// Keep staged changes separate from what a node last acknowledged.
function grants(policy) {
  const result = new Map();
  for (const device of policy?.devices ?? []) {
    for (const id of device.targets) result.set(id + ' ' + device.key, device.name + ' → ' + id);
  }
  return result;
}
function preview(draft, published) {
  const before = grants(published?.policy),
    after = grants(draft.policy);
  const additions = [...after].filter(([key]) => !before.has(key));
  const removals = [...before].filter(([key]) => !after.has(key));
  const active = new Set(draft.policy.devices.flatMap((d) => d.targets));
  const empty = draft.policy.targets.filter((h) => !active.has(h.id));
  if (additions.length || removals.length) {
    const details = el('details');
    details.append(
      el(
        'summary',
        t('待签发授权变更', 'Pending grants') +
          '   +' +
          additions.length +
          ' / −' +
          removals.length,
      ),
    );
    details.ontoggle = () => {
      if (!details.open || details.childElementCount > 1) return;
      const changes = el('div', undefined, 'changes');
      for (const [marker, rows] of [
        ['−', removals],
        ['+', additions],
      ]) {
        for (const [, label] of rows) changes.append(el('div', marker + ' ' + label));
      }
      details.append(changes);
    };
    $('release').append(details);
  }
  if (empty.length)
    $('release').append(
      el(
        'p',
        t(
          '以下账户将没有托管密钥，需确认应急登录并使用 --allow-clear：',
          'No managed keys. Verify recovery access and use --allow-clear for ',
        ) + empty.map((t) => t.id).join(', '),
        'warning',
      ),
    );
}
function filterDevices() {
  const q = $('search').value.toLowerCase().trim();
  const rows = $('devices').querySelectorAll('[data-search]');
  let count = 0;
  for (const row of rows) {
    row.hidden = !row.dataset.search.includes(q);
    if (!row.hidden) count++;
  }
  $('noResults').hidden = !rows.length || !!count;
}
$('search').oninput = filterDevices;

function draw() {
  const { draft, published, reports, events, seq } = state;
  const { devices, targets } = draft.policy;
  const pending = published
    ? draft.revision !== published.revision
    : Boolean(devices.length || targets.length);
  $('instance').textContent = 'KEYDOCK / ' + state.instance.slice(0, 8);
  $('release').className = pending ? 'pending' : '';
  const releaseState = pending
    ? t('尚未签发', 'Not published')
    : published
      ? t('已签发', 'Published')
      : t('开始配置', 'Getting started');
  $('release').replaceChildren(
    el('b', 'v' + seq + ' · ' + t('草稿', 'Draft') + ' #' + draft.revision + ' · ' + releaseState),
  );
  if (!targets.length) {
    $('release').append(
      el(
        'p',
        t(
          '先添加目标账户，再登记设备公钥并勾选授权。',
          'Add a target account, then register a public key and select its grants.',
        ),
      ),
    );
  } else if (pending) {
    $('release').append(
      el('code', 'keydock review OWNER_DIR'),
      el(
        'small',
        t(
          '请在签名机核对公钥指纹和账户，再执行 keydock publish。',
          'Verify fingerprints and accounts on your signer before running keydock publish.',
        ),
      ),
    );
    preview(draft, published);
  }
  const age = (id) => state.time + (Date.now() - loadedAt) / 1000 - reports[id][1];
  const fresh = (id) => reports[id] && reports[id][0].seq === seq && age(id) < 900;
  $('metrics').replaceChildren();
  for (const [label, value] of [
    [t('设备', 'Devices'), devices.length],
    [t('目标账户', 'Accounts'), targets.length],
    [t('已同步 v', 'On v') + seq, targets.filter((h) => fresh(h.id)).length],
  ]) {
    const m = el('div', label, 'metric');
    m.append(el('b', value));
    $('metrics').append(m);
  }
  $('filter').hidden = devices.length < 2;
  if ($('filter').hidden) $('search').value = '';
  $('devices').replaceChildren();
  for (const d of devices) {
    const row = el('div', undefined, 'card'),
      info = el('div'),
      fp = el('code');
    row.dataset.search = [d.name, ...d.targets].join(' ').toLowerCase();
    info.append(
      el('b', d.name),
      fp,
      el('small', d.targets.join(' · ') || t('无授权', 'No grants')),
    );
    fingerprint(d.key, fp).catch(() => {
      fp.textContent = t('无法计算指纹', 'Fingerprint unavailable');
    });
    const controls = el('div', undefined, 'bar'),
      edit = el('button', t('授权', 'Grants')),
      del = el('button', t('移除', 'Remove'));
    edit.onclick = () => device(d);
    del.onclick = () =>
      openEditor(
        t('从草稿移除 ', 'Remove from draft ') + d.name,
        [el('p', t('签发并同步后才会生效。', 'Takes effect after publishing and syncing.'))],
        (p) => {
          p.devices = p.devices.filter((v) => v.name !== d.name);
        },
      );
    controls.append(edit, del);
    row.append(info, controls);
    $('devices').append(row);
  }
  if (!devices.length)
    $('devices').append(
      el(
        'div',
        t('添加电脑或手机的 Ed25519 公钥。', 'Add an Ed25519 public key from a computer or phone.'),
        'card',
      ),
    );
  const none = el('p', t('没有匹配设备', 'No matching devices'));
  none.id = 'noResults';
  $('devices').append(none);
  filterDevices();
  $('targets').replaceChildren();
  for (const h of targets) {
    const row = el('div', undefined, 'card'),
      r = reports[h.id];
    const status = !r
      ? t('未收到回执', 'No receipt')
      : fresh(h.id)
        ? t('已同步', 'Current')
        : age(h.id) >= 900
          ? t('超过 15 分钟未上报', 'Stale')
          : t('等待更新', 'Pending');
    row.append(
      el('b', h.login + ' @ ' + h.id),
      el('small', status + (r ? ' · v' + r[0].seq + ' · ' + when(r[1]) : '')),
    );
    if (!published?.policy.targets.some((v) => v.id === h.id)) {
      const remove = el('button', t('移除', 'Remove'));
      remove.onclick = () =>
        openEditor(t('移除草稿账户 ', 'Remove draft target ') + h.id, [], (p) => {
          p.targets = p.targets.filter((v) => v.id !== h.id);
          for (const d of p.devices) d.targets = d.targets.filter((id) => id !== h.id);
        });
      row.append(remove);
    }
    $('targets').append(row);
  }
  if (!targets.length)
    $('targets').append(
      el(
        'div',
        t('先为每个主机账户设置唯一标识。', 'Start with a unique ID for each host account.'),
        'card',
      ),
    );
  $('events').replaceChildren(
    ...events.map((e) =>
      el('div', when(Number(e.split(' ')[0])) + ' · ' + e.slice(e.indexOf(' ') + 1)),
    ),
  );
}
function openEditor(title, fields, op) {
  $('title').textContent = title;
  $('fields').replaceChildren(...fields);
  change = op;
  $('problem').textContent = '';
  $('dialog').showModal();
}
function field(label, placeholder, area = false) {
  const l = el('label', label),
    input = el(area ? 'textarea' : 'input');
  input.placeholder = placeholder;
  input.required = true;
  input.autocomplete = 'off';
  if (area) {
    input.rows = 4;
    input.maxLength = 4096;
  } else {
    input.maxLength = 48;
    input.pattern = '[A-Za-z0-9][A-Za-z0-9_.\\-]{0,47}';
  }
  l.append(input);
  return [l, input];
}
$('dialog').oncancel = (e) => {
  if ($('save').disabled) e.preventDefault();
};
$('dialog').onclose = () => {
  $('fields').replaceChildren();
  change = null;
};
$('cancel').onclick = () => $('dialog').close();
$('edit').onsubmit = async (e) => {
  e.preventDefault();
  $('save').disabled = $('cancel').disabled = true;
  try {
    const d = structuredClone(state.draft);
    change(d.policy);
    state.draft = await request('draft', d);
    $('dialog').close();
    draw();
    message();
  } catch (err) {
    $('problem').textContent = err.message;
  } finally {
    $('save').disabled = $('cancel').disabled = false;
  }
};
$('addHost').onclick = () => {
  const [a, id] = field(t('唯一目标 ID', 'Unique ID'), 'web-01'),
    [b, login] = field(t('Linux 用户名', 'Linux login'), 'deploy');
  openEditor(
    t('添加目标账户', 'Add target'),
    [
      a,
      b,
      el(
        'p',
        t(
          '签发后 ID 和账户固定，停用时撤销全部授权。',
          'Bindings are permanent after publishing. Retire by clearing grants.',
        ),
      ),
    ],
    (p) => {
      p.targets.push({ id: id.value, login: login.value });
    },
  );
};
function device(d) {
  const [a, name] = field(t('设备名', 'Device name'), 'laptop'),
    [b, key] = field(t('仅公钥', 'Public key only'), 'ssh-ed25519 AAAA…', true);
  const fields = d ? [el('b', d.name)] : [a, b];
  fields.push(el('p', t('勾选允许登录的账户', 'Allow access to')));
  if (state.draft.policy.targets.length > 1) {
    const choices = el('div', undefined, 'bar');
    for (const [label, checked] of [
      [t('全选', 'Select all'), true],
      [t('取消全选', 'Clear selection'), false],
    ]) {
      const btn = el('button', label);
      btn.type = 'button';
      btn.onclick = () =>
        boxes.forEach((c) => {
          c.checked = checked;
        });
      choices.append(btn);
    }
    fields.push(choices);
  }
  const boxes = state.draft.policy.targets.map((h) => {
    const label = el('label'),
      input = el('input');
    input.type = 'checkbox';
    input.value = h.id;
    input.checked = !!d?.targets.includes(h.id);
    label.append(input, ' ' + h.login + ' @ ' + h.id);
    fields.push(label);
    return input;
  });
  openEditor(t('设备授权', 'Device grants'), fields, (p) => {
    const targets = boxes.filter((c) => c.checked).map((c) => c.value);
    if (d) {
      p.devices.find((v) => v.name === d.name).targets = targets;
      return;
    }
    const line = key.value.trim();
    if (!/^ssh-ed25519[ \t]+[A-Za-z0-9+/]{68}([ \t]+[^\r\n]*)?$/.test(line))
      throw Error(t('请粘贴一行 Ed25519 公钥', 'Paste a single Ed25519 public key'));
    p.devices.push({ name: name.value, key: line.split(/\s+/).slice(0, 2).join(' '), targets });
  });
}
$('addKey').onclick = () => device();
locale();
