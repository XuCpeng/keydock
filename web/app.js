'use strict';
const $ = id => document.getElementById(id);
let en = !navigator.language.startsWith('zh'), token = '', state, change;
const t = (zh, english) => en ? english : zh;
const el = (tag, text, css) => {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (css) n.className = css;
  return n;
};
function locale() {
  document.documentElement.lang = en ? 'en' : 'zh-CN';
  document.querySelectorAll('[data-en]').forEach(n => {
    n.dataset.zh ??= n.textContent;
    n.textContent = t(n.dataset.zh, n.dataset.en);
  });
  $('lang').textContent = t('EN','中文');
  if (state) draw();
}
$('lang').onclick = () => { en = !en; locale(); };
$('logout').onclick = () => location.reload();
function message(text='') {
  $('msg').textContent = text;
  $('msg').hidden = !text;
}
async function request(path, body) {
  const r = await fetch('/v1/'+path, {
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
    method:body?'PUT':'GET',body:body?JSON.stringify(body):undefined,redirect:'error'
  });
  if (!r.ok) throw Error(({
    401:t('令牌无效','Invalid token'),
    409:t('草稿已变化，请刷新后重试','Draft changed. Refresh and try again.'),
    422:t('检查名称、公钥、重复项和账户绑定','Check names, keys, duplicates and bindings.')
  })[r.status] || 'HTTP '+r.status);
  return r.json();
}
async function refresh() {
  try {
    state = await request('state');
    $('gate').hidden=true;
    $('logout').hidden=$('console').hidden=false;
    message();draw();
  } catch(e) { message(e.message); }
}
$('refresh').onclick=refresh;
$('login').onsubmit=e=>{
  e.preventDefault();
  token=$('token').value.trim();
  $('token').value='';
  if (!/^[a-f0-9]{64}$/.test(token)) return message(t('请输入管理令牌','Expected an administrator token'));
  refresh();
};
const when=s=>new Date(s*1000).toLocaleString();
async function fingerprint(key,n) {
  const bytes=Uint8Array.from(atob(key.split(' ')[1]),c=>c.charCodeAt(0));
  const sha=await crypto.subtle.digest('SHA-256',bytes);
  n.textContent='SHA256:'+btoa(String.fromCharCode(...new Uint8Array(sha))).replace(/=+$/,'');
}
function draw(){
  const {draft,published,reports,events,seq}=state;
  const {devices,targets}=draft.policy;
  const pending=draft.revision!==published?.revision;
  $('instance').textContent='KEYDOCK / '+state.instance.slice(0,8);
  $('release').className=pending?'pending':'';
  $('release').replaceChildren(el('b','v'+seq+' · '+t('草稿','Draft')+' #'+draft.revision+' · '+
    (pending?t('尚未签发','Not published'):t('已签发','Published'))));
  if (pending) $('release').append(el('code','keydock review <owner-dir>'),
    el('small',t('在签名机上核对指纹，再运行 keydock publish。','Review fingerprints on your signer, then run keydock publish.')));
  const fresh=id=>reports[id] && reports[id][0].seq===seq && state.time-reports[id][1]<900;
  $('metrics').replaceChildren();
  for (const [label,value] of [[t('设备','Devices'),devices.length],[t('目标账户','Accounts'),targets.length],
      [t('近期已同步','Current'),targets.filter(h=>fresh(h.id)).length]]){
    const m=el('div',label,'metric');m.append(el('b',value));$('metrics').append(m);
  }
  $('devices').replaceChildren();
  for (const d of devices){
    const row=el('div',undefined,'card'),info=el('div'),fp=el('code');
    info.append(el('b',d.name),fp,el('small',d.targets.join(' · ')||t('无授权','No grants')));
    fingerprint(d.key,fp).catch(()=>{fp.textContent=t('无法计算指纹','Fingerprint unavailable');});
    const controls=el('div',undefined,'bar'),edit=el('button',t('授权','Grants')),del=el('button',t('移除','Remove'));
    edit.onclick=()=>device(d); del.onclick=()=>openEditor(t('从草稿移除 ','Remove from draft ')+d.name,
      [el('p',t('签发并同步后才会生效。','Takes effect after publishing and syncing.'))],
      p=>{p.devices=p.devices.filter(v=>v.name!==d.name);});
    controls.append(edit,del);row.append(info,controls);$('devices').append(row);
  }
  if(!devices.length) $('devices').append(el('div',t('添加电脑或手机的 Ed25519 公钥。','Add an Ed25519 public key from a computer or phone.'),'card'));
  $('targets').replaceChildren();
  for (const h of targets){
    const row=el('div',undefined,'card'),r=reports[h.id];
    const status=!r?t('未收到回执','No receipt'):fresh(h.id)?t('已同步','Current'):
      state.time-r[1]>=900?t('超过 15 分钟未上报','Stale'):t('等待更新','Pending');
    row.append(el('b',h.login+' @ '+h.id),el('small',status+(r?' · v'+r[0].seq+' · '+when(r[1]):'')));
    if(!published?.policy.targets.some(v=>v.id===h.id)){
      const remove=el('button',t('移除','Remove'));
      remove.onclick=()=>openEditor(t('移除草稿账户 ','Remove draft target ')+h.id,[],p=>{
        p.targets=p.targets.filter(v=>v.id!==h.id);for(const d of p.devices)d.targets=d.targets.filter(id=>id!==h.id);
      });
      row.append(remove);
    }
    $('targets').append(row);
  }
  if(!targets.length) $('targets').append(el('div',t('先为每个主机账户设置唯一标识。','Start with a unique ID for each host account.'),'card'));
  $('events').replaceChildren(...events.map(e=>el('div',when(Number(e.split(' ')[0]))+' · '+e.slice(e.indexOf(' ')+1))));
}
function openEditor(title,fields,op){
  $('title').textContent=title;$('fields').replaceChildren(...fields);change=op;
  $('problem').textContent='';$('dialog').showModal();
}
function field(label,placeholder,area=false){
  const l=el('label',label),input=el(area?'textarea':'input');
  input.placeholder=placeholder;input.required=true;input.autocomplete='off';
  if(area){input.rows=4;input.maxLength=4096;}else{input.maxLength=48;input.pattern='[A-Za-z0-9][A-Za-z0-9_.\\-]{0,47}';}
  l.append(input);return [l,input];
}
$('cancel').onclick=()=>$('dialog').close();
$('edit').onsubmit=async e=>{
  e.preventDefault();$('save').disabled=true;
  try{
    const d=structuredClone(state.draft);
    change(d.policy);
    state.draft=await request('draft',d);
    $('dialog').close();draw();message();
  }catch(err){$('problem').textContent=err.message;}finally{$('save').disabled=false;}
};
$('addHost').onclick=()=>{
  const [a,id]=field(t('唯一目标 ID','Unique ID'),'web-01'),[b,login]=field(t('Linux 用户名','Linux login'),'deploy');
  openEditor(t('添加目标账户','Add target'),[a,b,el('p',t('签发后 ID 和账户固定，停用时撤销全部授权。','Bindings are permanent after publishing. Retire by clearing grants.'))],
    p=>{p.targets.push({id:id.value,login:login.value});});
};
function device(d){
  const [a,name]=field(t('设备名','Device name'),'laptop'),[b,key]=field(t('仅公钥','Public key only'),'ssh-ed25519 AAAA…',true);
  const fields=d?[el('b',d.name)]:[a,b];
  fields.push(el('p',t('勾选允许登录的账户','Allow access to')));
  const boxes=state.draft.policy.targets.map(h=>{
    const label=el('label'),input=el('input');input.type='checkbox';input.value=h.id;
    input.checked=!!d?.targets.includes(h.id); label.append(input,' '+h.login+' @ '+h.id);
    fields.push(label);return input;
  });
  openEditor(t('设备授权','Device grants'),fields,p=>{
    const targets=boxes.filter(c=>c.checked).map(c=>c.value);
    if(d){p.devices.find(v=>v.name===d.name).targets=targets;return;}
    const line=key.value.trim();
    if(!/^ssh-ed25519[ \t]+[A-Za-z0-9+/]{68}([ \t]+[^\r\n]*)?$/.test(line))throw Error(t('请粘贴一行 Ed25519 公钥','Paste a single Ed25519 public key'));
    p.devices.push({name:name.value,key:line.split(/\s+/).slice(0,2).join(' '),targets});
  });
}
$('addKey').onclick=()=>device();
locale();
