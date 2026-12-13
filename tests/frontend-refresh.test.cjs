const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../web/templates/static/app.js'), 'utf8');
const section = (start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));
const code = [
  section('async function api(', 'function startAutoRefresh('),
  source.split('\n').find(line => line.startsWith('function switchTab(')),
  section('function showLogin(', 'function setNotice('),
  section('async function loadUsers(', 'function fillHistoryUsers('),
  section('async function loadHistory(', 'async function loadHistoryDetail('),
  section('const qrRequests =', 'async function refreshTab('),
  section('async function refreshTab(', 'function openUserDialog('),
  section('async function logout(', '$("#loginForm").addEventListener'),
].join('\n');
const deferred = () => { let resolve, reject; const promise = new Promise((a,b) => { resolve=a;reject=b; }); return {promise,resolve,reject}; };
const response = (data, status=200) => ({ok: status >= 200 && status < 300,status,json: async () => ({Data:data}),blob: async () => new Blob(['png'])});
function fixture(fetch) {
  const nodes = new Map();
  const rendered = [];
  const notices = [];
  const revoked = [];
  let blobID=0;
  const node = (key) => {
    if (!nodes.has(key)) nodes.set(key,{value:'',hidden:false,open:false,dataset:{},classList:{toggle(){}},close(){this.open=false;},removeAttribute(name){delete this[name];}});
    return nodes.get(key);
  };
  const context = {
    state:{tab:'home',refreshEnabled:true,refreshing:false,refreshPending:false,refreshPendingForce:false,refreshGeneration:0,refreshController:null,refreshPromise:null,overviewFetchedAt:0,processFetchedAt:0,certFetchedAt:0,users:[],history:{listRequestId:0,requestId:0}},
    fetch,AbortController,URLSearchParams,Blob,setTimeout,clearTimeout,clearInterval,Date,Promise,Error,
    URL:{createObjectURL:()=>`blob:fixture-${++blobID}`,revokeObjectURL:url=>revoked.push(url)},
    $:node,$$:()=>[],titles:{home:['home','home'],users:['users','users'],history:['history','history']},window:{},
    startAutoRefresh(){},form:data=>({method:'POST',body:new URLSearchParams(data)}),
    renderActive:data=>rendered.push(['home',data]),renderDashboardOverview(){},renderUsers:data=>rendered.push(['users',data]),renderHistory:data=>rendered.push(['history',data]),
    renderService(){},renderSystem(){},setNotice:message=>notices.push(message),setSystemNotice:message=>notices.push(message),
    setDefaultHistoryDates(){},fillHistoryUsers(){},historyParams:()=>new URLSearchParams(),
  };
  vm.createContext(context);vm.runInContext(code,context);
  return {context,node,rendered,notices,revoked};
}
test('finite delayed home request does not discard the users refresh or render stale home data', async () => {
  const old = deferred();const calls=[];
  const f=fixture(async path=>{calls.push(path);if(path==='/common/activeUsers')return old.promise;if(path.startsWith('/trojan/user'))return response({userList:[{ID:2}]});return response({});});
  const first=f.context.refresh();
  f.context.switchTab('users');
  await first;
  old.resolve(response({old:true}));await new Promise(r=>setImmediate(r));
  assert.equal(calls.filter(path=>path.startsWith('/trojan/user')).length,1);
  assert.deepEqual(f.rendered.map(r=>r[0]),['users']);assert.equal(f.context.state.refreshing,false);
});
test('A to B to A ignores the first A response even though the tab name matches again', async () => {
  const old=deferred();let count=0;
  const f=fixture(async path=>path==='/common/activeUsers'?(++count===1?old.promise:response({version:2})):response({}));
  const first=f.context.refresh();f.context.switchTab('users');f.context.switchTab('home');await first;
  old.resolve(response({version:1}));await new Promise(r=>setImmediate(r));
  assert.deepEqual(f.rendered,[['home',{version:2}]]);
});
test('multiple automatic refreshes coalesce into one replay', async () => {
  const old=deferred();let calls=0;
  const f=fixture(async path=>path==='/common/activeUsers'?(++calls===1?old.promise:response({version:2})):response({}));
  const first=f.context.refresh();f.context.refresh();f.context.refresh();old.resolve(response({version:1}));await first;
  assert.equal(calls,2);assert.equal(f.context.state.refreshPending,false);
});
test('application timeout covers an unread response body', async () => {
  let signal;
  const f=fixture(async (_,options)=>{signal=options.signal;return {ok:true,status:200,json:()=>new Promise(()=>{})};});
  await assert.rejects(f.context.api('/slow',{timeoutMs:15}),/请求超时/);
  assert.equal(signal.aborted,true);
});
test('a rejected network request releases the lock and permits a later successful refresh', async () => {
  const f=fixture(async ()=>{throw new Error('fixture network failure');});await f.context.refresh();
  assert.equal(f.context.state.refreshing,false);assert.match(f.notices.at(-1),/fixture network failure/);
  f.context.fetch=async ()=>response({recovered:true});await f.context.refresh();assert.equal(f.rendered.length,1);
});
test('401 clears queued refreshes and switches to login without replaying unauthorized requests', async () => {
  const old=deferred();let activeCalls=0;
  const f=fixture(async path=>path==='/common/activeUsers'?(activeCalls++,old.promise):response({}));
  const first=f.context.refresh();f.context.refresh();old.resolve(response({},401));await first;
  assert.equal(f.context.state.refreshEnabled,false);assert.equal(activeCalls,1);assert.equal(f.context.state.refreshPending,false);
});
test('logout cancels and drops queued refreshes before the logout request resolves', async () => {
  const logout=deferred();let calls=0;
  const f=fixture(async path=>path==='/auth/logout'?logout.promise:(calls++,new Promise(()=>{})));
  const first=f.context.refresh();f.context.refresh();const done=f.context.logout();await first;
  assert.equal(f.context.state.refreshEnabled,false);assert.equal(f.context.state.refreshPending,false);assert.equal(calls,2);
  logout.resolve(response({}));await done;
});
test('history loading does not mutate users or render after leaving the page', async () => {
  const old=deferred();const f=fixture(async ()=>old.promise);f.context.state.tab='history';
  const first=f.context.loadHistory();f.context.invalidateRefresh();f.context.state.tab='users';old.resolve(response({userList:[{ID:1}]}));await first;
  assert.deepEqual(f.context.state.users,[]);assert.equal(f.rendered.length,0);
});
test('QR data uses POST and object URLs are reclaimed on close', async () => {
  let request;
  const f=fixture(async (path,options)=>{request={path,options};return response({});});
  f.node('#shareDialog').open=true;const image=f.node('qr-image');await f.context.setQR(image,'DUMMY_SENTINEL');
  assert.equal(request.path,'/common/qrcode');assert.equal(request.options.method,'POST');assert.match(request.options.body.toString(),/DUMMY_SENTINEL/);
  assert.equal(image.src,'blob:fixture-1');f.context.clearShareQR();assert.deepEqual(f.revoked,['blob:fixture-1']);assert.equal(image.src,undefined);
});
test('an old QR response cannot replace a new user image', async () => {
  const old=deferred();let count=0;
  const f=fixture(async ()=>++count===1?old.promise:response({}));f.node('#shareDialog').open=true;
  const image=f.node('qr-image');const first=f.context.setQR(image,'OLD_DUMMY');await f.context.setQR(image,'NEW_DUMMY');await first;
  old.resolve(response({}));await new Promise(r=>setImmediate(r));assert.equal(image.src,'blob:fixture-1');f.context.clearShareQR();
});
