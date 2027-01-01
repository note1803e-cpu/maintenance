const HUB_ORIGIN = 'https://hub.note1803e.workers.dev';
const COOKIE = 'maintenance_session';
const SESSION_SECONDS = 60 * 60 * 12;
const ADMIN_EMAILS = ['note1803e@gmail.com'];
const DEFAULT_STATE = {
  settings: {
    appName: 'Smart Maintenance Hub', appSubtitle: 'ระบบซ่อมบำรุงในอาคาร', theme: 'cyan',
    logo: { mode: 'emoji', emoji: '🏢', bg: '#06b6d4', dataUrl: '' },
    background: { mode: 'preset', preset: 'slate', gradC1: '#0f172a', gradC2: '#1e1b4b', gradAngle: 135, imageUrl: '', dim: 45, blur: 0, orbs: true },
    motion: 'dynamic', menuLabels: { dashboard: 'ภาพรวมระบบ', schedule: 'ตารางซ่อมบำรุง', assets: 'ทะเบียนทรัพย์สิน', plans: 'แผนการซ่อม & PM', request: 'แจ้งซ่อมล่วงหน้า', settings: 'ตั้งค่าระบบอิสระ' }
  },
  categories: [
    { name: 'ระบบแอร์', color: '#38bdf8' }, { name: 'ระบบไฟฟ้า', color: '#f59e0b' },
    { name: 'ระบบประปา', color: '#10b981' }, { name: 'ลิฟต์และบันไดเลื่อน', color: '#a855f7' },
    { name: 'โครงสร้างและทั่วไป', color: '#f43f5e' }
  ],
  locations: ['อาคาร A ชั้น 1 ล็อบบี้', 'อาคาร A ชั้น 3 ห้องประชุม', 'อาคาร B ชั้น 2 สำนักงาน', 'ห้องปั๊มน้ำ ชั้นใต้ดิน B1', 'ดาดฟ้า อาคาร A'],
  technicians: ['ช่างสมชาย (ไฟฟ้า)', 'ช่างวิชัย (แอร์)', 'ช่างนพดล (ประปา)', 'ทีมช่างอาคารกลาง'],
  assets: [], tickets: [], pmPlans: [], stockItems: [], stockMovements: []
};
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra } });
const corsHeaders = (origin) => ({ 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true', 'Vary': 'Origin' });
const randomToken = (n = 32) => { const b = new Uint8Array(n); crypto.getRandomValues(b); return [...b].map(x => x.toString(16).padStart(2, '0')).join(''); };
async function sha(value) { const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)); return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, '0')).join(''); }
function cookieValue(request, name) { const raw = request.headers.get('Cookie') || ''; for (const part of raw.split(';')) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim()); } return ''; }
function cookie(token, maxAge = SESSION_SECONDS) { return `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
function validOrigin(request) { const origin = request.headers.get('Origin'); return !origin || origin === new URL(request.url).origin; }
function mergeState(input) {
  const out = structuredClone(DEFAULT_STATE);
  if (!input || typeof input !== 'object' || Array.isArray(input)) return out;
  out.settings = { ...out.settings, ...(input.settings || {}), background: { ...out.settings.background, ...(input.settings?.background || {}) }, menuLabels: { ...out.settings.menuLabels, ...(input.settings?.menuLabels || {}) } };
  for (const key of ['categories', 'locations', 'technicians', 'assets', 'tickets', 'pmPlans', 'stockItems', 'stockMovements']) if (Array.isArray(input[key])) out[key] = input[key];
  return out;
}
async function ensureSchema(env) {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_state (id TEXT PRIMARY KEY, state_json TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_backups (id TEXT PRIMARY KEY, object_key TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, note TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, email TEXT NOT NULL, display_name TEXT, role TEXT NOT NULL CHECK(role IN ('admin','user')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TEXT NOT NULL, revoked_at TEXT)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_app_sessions_user ON app_sessions(user_id)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, email TEXT NOT NULL, action TEXT NOT NULL, collection TEXT, record_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, details_json TEXT)`),
    env.DB.prepare(`INSERT OR IGNORE INTO app_state (id,state_json) VALUES ('main',?)`).bind(JSON.stringify(DEFAULT_STATE))
  ]);
}
async function getSession(request, env) {
  const token = cookieValue(request, COOKIE); if (!token) return null;
  const row = await env.DB.prepare(`SELECT user_id,email,display_name,role,expires_at FROM app_sessions WHERE token_hash=? AND revoked_at IS NULL AND expires_at>CURRENT_TIMESTAMP`).bind(await sha(token)).first();
  return row ? { ...row, tokenHash: await sha(token) } : null;
}
function roleFor(email, env) { const allowed = (env.ADMIN_EMAILS || ADMIN_EMAILS.join(',')).split(',').map(x => x.trim().toLowerCase()).filter(Boolean); return allowed.includes(String(email || '').toLowerCase()) ? 'admin' : 'user'; }
async function audit(env, user, action, collection = null, recordId = null, details = null) {
  await env.DB.prepare(`INSERT INTO app_audit_log(user_id,email,action,collection,record_id,details_json) VALUES(?,?,?,?,?,?)`).bind(user.user_id || user.id,user.email,action,collection,recordId,details ? JSON.stringify(details) : null).run();
}
async function readState(env) {
  const row = await env.DB.prepare(`SELECT state_json,updated_at FROM app_state WHERE id='main'`).first();
  return { state: mergeState(row ? JSON.parse(row.state_json) : DEFAULT_STATE), updatedAt: row?.updated_at || null };
}
async function writeStateCAS(env, next, expectedUpdatedAt) {
  const result = await env.DB.prepare(`UPDATE app_state SET state_json=?,updated_at=strftime('%Y-%m-%d %H:%M:%f','now') WHERE id='main' AND updated_at=?`).bind(JSON.stringify(next), expectedUpdatedAt).run();
  return Number(result.meta?.changes || 0) === 1;
}
async function mutateStateCAS(env, transform) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const current = await readState(env);
    const next = await transform(current.state);
    if (await writeStateCAS(env, next, current.updatedAt)) {
      return { state: next, previousUpdatedAt: current.updatedAt };
    }
  }
  throw new Error('ข้อมูลมีการเปลี่ยนแปลงพร้อมกัน กรุณาลองอีกครั้ง');
}
async function appendRecord(env, user, collection, item) {
  if (!['tickets','assets','pmPlans'].includes(collection)) throw new Error('Collection is not allowed for user-created records');
  if (!item || typeof item !== 'object' || Array.isArray(item) || !String(item.id || '').trim() || JSON.stringify(item).length > 50000) throw new Error('Invalid record or record too large');
  for (let attempt=0; attempt<4; attempt++) {
    const current = await readState(env);
    const list = current.state[collection];
    let safeId = String(item.id);
    if (list.some(x => String(x.id) === safeId)) safeId = `${safeId}-${randomToken(3).slice(0,6)}`;
    const safeItem = { ...item, id: safeId, created_by: user.user_id || user.id, created_by_email: user.email, created_at: new Date().toISOString() };
    const next = { ...current.state, [collection]: [safeItem, ...list] };
    if (await writeStateCAS(env, next, current.updatedAt)) {
      await audit(env,user,'record.create',collection,String(item.id));
      return safeItem;
    }
  }
  throw new Error('ข้อมูลมีการเปลี่ยนแปลงพร้อมกัน กรุณาลองอีกครั้ง');
}
async function routeApi(request, env, url) {
  const method = request.method;
  if (method === 'OPTIONS') return new Response(null,{status:204,headers:{...corsHeaders(url.origin),'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Access-Control-Allow-Headers':'Content-Type'}});
  if (!validOrigin(request) || (['POST','PUT','DELETE','PATCH'].includes(method) && request.headers.get('Origin') !== url.origin)) return json({ error: 'Origin not allowed' }, 403);
  if (url.pathname === '/api/health' && method === 'GET') {
    try { await ensureSchema(env); await env.BUCKET.list({limit:1}); const s=await readState(env); return json({ok:true,worker:'maintenance',d1:true,r2:true,hub:'https://hub.note1803e.workers.dev',cloudSync:true,auth:'hub-handoff',updatedAt:s.updatedAt}); }
    catch(e) { return json({ok:false,error:'Cloud resource health check failed'},503); }
  }
  await ensureSchema(env);
  if (url.pathname === '/api/auth/me' && method === 'GET') {
    const user = await getSession(request,env); return user ? json({authenticated:true,user:{id:user.user_id,email:user.email,display_name:user.display_name},role:user.role}) : json({authenticated:false},401);
  }
  if (url.pathname === '/api/auth/logout' && method === 'POST') {
    const token=cookieValue(request,COOKIE); if(token) await env.DB.prepare(`UPDATE app_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE token_hash=?`).bind(await sha(token)).run();
    return json({ok:true},200, { 'Set-Cookie': cookie('',0) });
  }
  if (url.pathname === '/auth/callback' && method === 'GET') {
    const code=url.searchParams.get('code')||''; if(code.length<32||code.length>128) return new Response('Invalid Hub handoff code',{status:400});
    try {
      const response=await fetch(HUB_ORIGIN+'/api/auth/exchange',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,audience:'maintenance'})});
      const data=await response.json().catch(()=>({})); if(!response.ok||!data.ok||!data.user?.id) return new Response('Hub authentication failed: '+(data.error||response.status),{status:401});
      const token=randomToken(32), role=roleFor(data.user.email,env), expiresAt=new Date(Date.now()+SESSION_SECONDS*1000).toISOString().replace('T',' ').replace('Z','');
      await env.DB.prepare(`INSERT INTO app_sessions(token_hash,user_id,email,display_name,role,expires_at) VALUES(?,?,?,?,?,?)`).bind(await sha(token),data.user.id,data.user.email,data.user.display_name||'',role,expiresAt).run();
      return new Response(null,{status:303,headers:{Location:'/', 'Set-Cookie':cookie(token),'Cache-Control':'no-store','Referrer-Policy':'no-referrer'}});
    } catch(e) { return new Response('Hub authentication service unavailable',{status:503}); }
  }
  const user=await getSession(request,env); if(!user) return json({error:'ต้องเข้าสู่ระบบผ่าน Hub ก่อนใช้งาน'},401);
  const fileMatch=url.pathname.match(/^\/api\/file\/(uploads\/[A-Za-z0-9._-]+)$/);
  if(fileMatch&&method==='GET') {
    const object=await env.BUCKET.get(fileMatch[1]);
    if(!object) return json({error:'File not found'},404);
    return new Response(object.body,{headers:{'Content-Type':object.httpMetadata?.contentType||'application/octet-stream','Cache-Control':'private, max-age=3600','X-Content-Type-Options':'nosniff'}});
  }
  if(url.pathname==='/api/state'&&method==='GET') { const data=await readState(env); return json({...data,role:user.role,user:{id:user.user_id,email:user.email,display_name:user.display_name}}); }
  if(url.pathname==='/api/state'&&method==='PUT') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่แก้ไขข้อมูลและการตั้งค่าได้'},403);
    const body=await request.json().catch(()=>null); if(!body?.state || JSON.stringify(body.state).length > 1500000) return json({error:'Invalid state payload or state exceeds 1.5 MB'},400);
    const nextInput=mergeState(body.state);
    let previousUpdatedAt = null;
    await mutateStateCAS(env, current => {
      const next = mergeState(nextInput);
      for (const collection of ['tickets','assets','pmPlans']) {
        const oldById = new Map((current[collection] || []).map(item => [String(item.id), item]));
        next[collection] = next[collection].map(item => {
          const old = oldById.get(String(item.id));
          if (old) return { ...item, created_by: old.created_by || null, created_by_email: old.created_by_email || null, created_at: old.created_at || null };
          return { ...item, created_by: user.user_id, created_by_email: user.email, created_at: new Date().toISOString() };
        });
      }
      return next;
    }).then(result => { previousUpdatedAt = result.previousUpdatedAt; });
    await audit(env,user,'state.update',null,null,{previousUpdatedAt}); return json({ok:true,updatedAt:new Date().toISOString()});
  }
  if(url.pathname==='/api/stock/items'&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่เพิ่มหรือแก้ไขรายการสต๊อกได้'},403);
    const body=await request.json().catch(()=>null), item=body?.item;
    if(!item||typeof item!=='object'||!String(item.id||'').trim()||!String(item.name||'').trim()||!String(item.unit||'').trim()) return json({error:'กรุณาระบุรหัส ชื่อ และหน่วยนับสินค้า'},400);
    try {
    const result=await mutateStateCAS(env,current=>{
      const items=current.stockItems||[];
      if(items.some(x=>String(x.id).toLowerCase()===String(item.id).toLowerCase()||String(x.barcode||'')&&String(x.barcode)===String(item.barcode||''))) throw new Error('รหัสสินค้าหรือบาร์โค้ดซ้ำ');
      const qty=Math.max(0,Number(item.quantity)||0);
      const nextItem={id:String(item.id).trim(),name:String(item.name).trim(),barcode:String(item.barcode||'').trim(),unit:String(item.unit).trim(),category:String(item.category||'ทั่วไป'),minStock:Math.max(0,Number(item.minStock)||0),quantity:qty,createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()};
      return {...current,stockItems:[...items,nextItem],stockMovements:[...(current.stockMovements||[]),{id:randomToken(8),itemId:nextItem.id,type:'initial',quantity:qty,balance:qty,reference:'เพิ่มรายการสินค้า',by:user.email,at:new Date().toISOString()}]};
    });
    await audit(env,user,'stock.item.create','stockItems',String(item.id));
    return json({ok:true,item:result.state.stockItems.find(x=>String(x.id)===String(item.id))},201);
    } catch(e) { return json({error:e.message||'เพิ่มสินค้าไม่สำเร็จ'},400); }
  }
  if(url.pathname==='/api/stock/move'&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่ปรับยอดสต๊อกได้'},403);
    const body=await request.json().catch(()=>null), itemId=String(body?.itemId||''), qty=Number(body?.quantity), type=String(body?.type||'');
    if(!itemId||!Number.isFinite(qty)||qty<=0||!['receive','issue','adjust'].includes(type)) return json({error:'ข้อมูลเคลื่อนไหวสต๊อกไม่ถูกต้อง'},400);
    try {
      const result=await mutateStateCAS(env,current=>{
        const items=[...(current.stockItems||[])], idx=items.findIndex(x=>String(x.id)===itemId);
        if(idx<0) throw new Error('ไม่พบสินค้าในสต๊อก');
        const item={...items[idx]}, delta=type==='receive'?qty:type==='issue'?-qty:qty-Number(item.quantity||0);
        const balance=Number(item.quantity||0)+delta;
        if(balance<0) throw new Error('จำนวนคงเหลือไม่เพียงพอ');
        item.quantity=balance; item.updatedAt=new Date().toISOString(); items[idx]=item;
        const movement={id:randomToken(8),itemId,type,quantity:Math.abs(delta),balance,reference:String(body.reference||''),by:user.email,at:new Date().toISOString(),note:String(body.note||'')};
        return {...current,stockItems:items,stockMovements:[...(current.stockMovements||[]),movement]};
      });
      await audit(env,user,'stock.move','stockItems',itemId,{type,quantity:qty});
      return json({ok:true,item:result.state.stockItems.find(x=>String(x.id)===itemId)});
    } catch(e) { return json({error:e.message||'ปรับยอดสต๊อกไม่สำเร็จ'},400); }
  }
  if(url.pathname==='/api/tickets'&&method==='POST') {
    const body=await request.json().catch(()=>null), ticket=body?.ticket, materials=Array.isArray(body?.materials)?body.materials:[];
    if(!ticket||typeof ticket!=='object'||!String(ticket.id||'').trim()) return json({error:'ข้อมูลใบงานซ่อมไม่ถูกต้อง'},400);
    if(materials.length>100) return json({error:'รายการอะไหล่มากเกินไป'},400);
    try {
      const result=await mutateStateCAS(env,current=>{
        if((current.tickets||[]).some(x=>String(x.id)===String(ticket.id))) throw new Error('รหัสงานซ่อมซ้ำ กรุณาลองบันทึกอีกครั้ง');
        const totals=new Map();
        for(const m of materials){const id=String(m.itemId||''),q=Number(m.quantity);if(!id||!Number.isInteger(q)||q<=0)throw new Error('จำนวนอะไหล่ต้องเป็นจำนวนเต็มมากกว่า 0');totals.set(id,(totals.get(id)||0)+q);}
        for(const id of totals.keys()) if(!(current.stockItems||[]).some(x=>String(x.id)===id)) throw new Error('ไม่พบอะไหล่ '+id);
        const safeTicket={...ticket,requestedMaterials:[...totals].map(([itemId,quantity])=>({itemId,quantity})),usedMaterials:[],created_by:user.user_id||user.id,created_by_email:user.email,created_at:new Date().toISOString()};
        return {...current,tickets:[safeTicket,...(current.tickets||[])]};
      });
      await audit(env,user,'repair.create','tickets',String(ticket.id),{requestedMaterials:materials});
      return json({ok:true,ticket:result.state.tickets.find(x=>String(x.id)===String(ticket.id))},201);
    } catch(e) { return json({error:e.message||'บันทึกงานซ่อมไม่สำเร็จ'},400); }
  }
  const consumeMatch=url.pathname.match(new RegExp('^/api/tickets/([^/]+)/materials/consume
    const body=await request.json().catch(()=>null), ticket=body?.ticket, materials=Array.isArray(body?.materials)?body.materials:[];
    if(!ticket||typeof ticket!=='object'||!String(ticket.id||'').trim()) return json({error:'ข้อมูลใบงานซ่อมไม่ถูกต้อง'},400);
    if(materials.length>100) return json({error:'รายการอะไหล่มากเกินไป'},400);
    try {
      const result=await mutateStateCAS(env,current=>{
        const tickets=[...(current.tickets||[])], items=[...(current.stockItems||[])], movements=[...(current.stockMovements||[])];
        if(tickets.some(x=>String(x.id)===String(ticket.id))) throw new Error('รหัสงานซ่อมซ้ำ กรุณาลองบันทึกอีกครั้ง');
        const totals=new Map();
        for(const m of materials){const id=String(m.itemId||''),q=Number(m.quantity);if(!id||!Number.isInteger(q)||q<=0)throw new Error('จำนวนอะไหล่ต้องเป็นจำนวนเต็มมากกว่า 0');totals.set(id,(totals.get(id)||0)+q);}
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id);if(idx<0)throw new Error('ไม่พบอะไหล่ '+id);if(Number(items[idx].quantity||0)<q)throw new Error('อะไหล่ '+items[idx].name+' คงเหลือไม่เพียงพอ');}
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id),item={...items[idx]};item.quantity=Number(item.quantity||0)-q;item.updatedAt=new Date().toISOString();items[idx]=item;movements.push({id:randomToken(8),itemId:id,type:'repair_use',quantity:q,balance:item.quantity,reference:String(ticket.id),by:user.email,at:new Date().toISOString()});}
        const safeTicket={...ticket,materials:[...totals].map(([itemId,quantity])=>({itemId,quantity})),created_by:user.user_id||user.id,created_by_email:user.email,created_at:new Date().toISOString()};
        return {...current,tickets:[safeTicket,...tickets],stockItems:items,stockMovements:movements};
      });
      await audit(env,user,'repair.create.with_stock','tickets',String(ticket.id),{materials});
      return json({ok:true,ticket:result.state.tickets.find(x=>String(x.id)===String(ticket.id)),stockItems:result.state.stockItems},201);
    } catch(e) { return json({error:e.message||'บันทึกงานซ่อมและตัดสต๊อกไม่สำเร็จ'},400); }
  }
  const addMatch=url.pathname.match(/^\/api\/records\/(tickets|assets|pmPlans)$/);
  if(addMatch&&method==='POST') {
    const body=await request.json().catch(()=>null); try { const item=await appendRecord(env,user,addMatch[1],body?.item); return json({ok:true,item},201); } catch(e) { return json({error:e.message||'Unable to add record'},400); }
  }
  const recordMatch=url.pathname.match(/^\/api\/records\/(tickets|assets|pmPlans)\/([^/]+)$/);
  if(recordMatch&&(method==='PUT'||method==='DELETE')) {
    if(user.role!=='admin') return json({error:'User มีสิทธิ์เพิ่มข้อมูลใหม่เท่านั้น'},403);
    const [,collection,id]=recordMatch; const recordId=decodeURIComponent(id);
    const body=method==='PUT'?await request.json().catch(()=>null):null;
    if(method==='PUT'&&!body?.item) return json({error:'Invalid record'},400);
    await mutateStateCAS(env, current => {
      const list=current[collection] || [];
      const nextList=method==='DELETE'
        ? list.filter(x=>String(x.id)!==recordId)
        : list.map(x=>String(x.id)===recordId?{...body.item,created_by:x.created_by,created_by_email:x.created_by_email,created_at:x.created_at}:x);
      return {...current,[collection]:nextList};
    });
    await audit(env,user,method==='DELETE'?'record.delete':'record.update',collection,recordId); return json({ok:true});
  }
  if(url.pathname==='/api/backup'&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่สำรองข้อมูลได้'},403);
    const data=await readState(env), id=randomToken(12), key=`backups/${new Date().toISOString().replace(/[:.]/g,'-')}-${id}.json`;
    await env.BUCKET.put(key,JSON.stringify({format:'maintenance-v2-backup',version:1,createdAt:new Date().toISOString(),createdBy:user.email,state:data.state}),{httpMetadata:{contentType:'application/json'}});
    await env.DB.prepare(`INSERT INTO app_backups(id,object_key,note) VALUES(?,?,?)`).bind(id,key,'Admin backup').run(); await audit(env,user,'backup.create'); return json({ok:true,id,key});
  }
  if(url.pathname==='/api/backups'&&method==='GET') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้น'},403);
    const rows=await env.DB.prepare(`SELECT id,object_key,created_at,note FROM app_backups ORDER BY created_at DESC LIMIT 50`).all(); return json({items:rows.results||[]});
  }
  const restore=url.pathname.match(/^\/api\/backup\/([^/]+)\/restore$/);
  if(restore&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่กู้คืนข้อมูลได้'},403);
    const row=await env.DB.prepare(`SELECT object_key FROM app_backups WHERE id=?`).bind(restore[1]).first(); if(!row) return json({error:'Backup not found'},404);
    const obj=await env.BUCKET.get(row.object_key); if(!obj) return json({error:'Backup file missing'},404);
    const payload=await obj.json(); if(payload?.format!=='maintenance-v2-backup'||!payload.state) return json({error:'Invalid backup file'},400);
    const next=mergeState(payload.state); await mutateStateCAS(env,()=>next); await audit(env,user,'backup.restore',null,restore[1]); return json({ok:true});
  }
  return json({error:'Not found'},404);
}
export default {
  async fetch(request, env) {
    const url=new URL(request.url);
    if(url.pathname.startsWith('/api/')||url.pathname==='/auth/callback') {
      try { return await routeApi(request,env,url); } catch(e) { return json({error:'Internal server error'},500); }
    }
    if(url.pathname==='/logout') return Response.redirect(url.origin+'/',303);
    const site = await env.BUCKET.get('__maintenance_site/index.html');
    if (!site) return new Response('Maintenance UI asset is missing', { status: 503 });
    return new Response(site.body, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });
  }
};));
  if(consumeMatch&&method==='POST') {
    const ticketId=decodeURIComponent(consumeMatch[1]),body=await request.json().catch(()=>null),materials=Array.isArray(body?.materials)?body.materials:[];
    if(!materials.length||materials.length>100) return json({error:'กรุณาระบุรายการอะไหล่ที่ใช้'},400);
    try {
      const result=await mutateStateCAS(env,current=>{
        const tickets=[...(current.tickets||[])],ti=tickets.findIndex(x=>String(x.id)===ticketId);
        if(ti<0) throw new Error('ไม่พบใบงานซ่อม');
        const totals=new Map();
        for(const m of materials){const id=String(m.itemId||''),q=Number(m.quantity);if(!id||!Number.isInteger(q)||q<=0)throw new Error('จำนวนอะไหล่ต้องเป็นจำนวนเต็มมากกว่า 0');totals.set(id,(totals.get(id)||0)+q);}
        const items=[...(current.stockItems||[])],movements=[...(current.stockMovements||[])];
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id);if(idx<0)throw new Error('ไม่พบอะไหล่ '+id);if(Number(items[idx].quantity||0)<q)throw new Error('อะไหล่ '+items[idx].name+' คงเหลือไม่เพียงพอ');}
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id),item={...items[idx]};item.quantity=Number(item.quantity||0)-q;item.updatedAt=new Date().toISOString();items[idx]=item;movements.push({id:randomToken(8),itemId:id,type:'repair_use',quantity:q,balance:item.quantity,reference:ticketId,by:user.email,at:new Date().toISOString()});}
        const t={...tickets[ti]},used=[...(t.usedMaterials||[])];
        for(const [itemId,quantity] of totals){const old=used.find(x=>String(x.itemId)===itemId);if(old)old.quantity=Number(old.quantity||0)+quantity;else used.push({itemId,quantity});}
        t.usedMaterials=used;tickets[ti]=t;
        return {...current,tickets,stockItems:items,stockMovements:movements};
      });
      await audit(env,user,'repair.material.consume','tickets',ticketId,{materials});
      return json({ok:true,ticket:result.state.tickets.find(x=>String(x.id)===ticketId),stockItems:result.state.stockItems},200);
    } catch(e) { return json({error:e.message||'บันทึกการใช้อะไหล่ไม่สำเร็จ'},400); }
  }
  if(url.pathname==='/api/tickets/with-stock'&&method==='POST') {
    const body=await request.json().catch(()=>null), ticket=body?.ticket, materials=Array.isArray(body?.materials)?body.materials:[];
    if(!ticket||typeof ticket!=='object'||!String(ticket.id||'').trim()) return json({error:'ข้อมูลใบงานซ่อมไม่ถูกต้อง'},400);
    if(materials.length>100) return json({error:'รายการอะไหล่มากเกินไป'},400);
    try {
      const result=await mutateStateCAS(env,current=>{
        const tickets=[...(current.tickets||[])], items=[...(current.stockItems||[])], movements=[...(current.stockMovements||[])];
        if(tickets.some(x=>String(x.id)===String(ticket.id))) throw new Error('รหัสงานซ่อมซ้ำ กรุณาลองบันทึกอีกครั้ง');
        const totals=new Map();
        for(const m of materials){const id=String(m.itemId||''),q=Number(m.quantity);if(!id||!Number.isInteger(q)||q<=0)throw new Error('จำนวนอะไหล่ต้องเป็นจำนวนเต็มมากกว่า 0');totals.set(id,(totals.get(id)||0)+q);}
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id);if(idx<0)throw new Error('ไม่พบอะไหล่ '+id);if(Number(items[idx].quantity||0)<q)throw new Error('อะไหล่ '+items[idx].name+' คงเหลือไม่เพียงพอ');}
        for(const [id,q] of totals){const idx=items.findIndex(x=>String(x.id)===id),item={...items[idx]};item.quantity=Number(item.quantity||0)-q;item.updatedAt=new Date().toISOString();items[idx]=item;movements.push({id:randomToken(8),itemId:id,type:'repair_use',quantity:q,balance:item.quantity,reference:String(ticket.id),by:user.email,at:new Date().toISOString()});}
        const safeTicket={...ticket,materials:[...totals].map(([itemId,quantity])=>({itemId,quantity})),created_by:user.user_id||user.id,created_by_email:user.email,created_at:new Date().toISOString()};
        return {...current,tickets:[safeTicket,...tickets],stockItems:items,stockMovements:movements};
      });
      await audit(env,user,'repair.create.with_stock','tickets',String(ticket.id),{materials});
      return json({ok:true,ticket:result.state.tickets.find(x=>String(x.id)===String(ticket.id)),stockItems:result.state.stockItems},201);
    } catch(e) { return json({error:e.message||'บันทึกงานซ่อมและตัดสต๊อกไม่สำเร็จ'},400); }
  }
  const addMatch=url.pathname.match(/^\/api\/records\/(tickets|assets|pmPlans)$/);
  if(addMatch&&method==='POST') {
    const body=await request.json().catch(()=>null); try { const item=await appendRecord(env,user,addMatch[1],body?.item); return json({ok:true,item},201); } catch(e) { return json({error:e.message||'Unable to add record'},400); }
  }
  const recordMatch=url.pathname.match(/^\/api\/records\/(tickets|assets|pmPlans)\/([^/]+)$/);
  if(recordMatch&&(method==='PUT'||method==='DELETE')) {
    if(user.role!=='admin') return json({error:'User มีสิทธิ์เพิ่มข้อมูลใหม่เท่านั้น'},403);
    const [,collection,id]=recordMatch; const recordId=decodeURIComponent(id);
    const body=method==='PUT'?await request.json().catch(()=>null):null;
    if(method==='PUT'&&!body?.item) return json({error:'Invalid record'},400);
    await mutateStateCAS(env, current => {
      const list=current[collection] || [];
      const nextList=method==='DELETE'
        ? list.filter(x=>String(x.id)!==recordId)
        : list.map(x=>String(x.id)===recordId?{...body.item,created_by:x.created_by,created_by_email:x.created_by_email,created_at:x.created_at}:x);
      return {...current,[collection]:nextList};
    });
    await audit(env,user,method==='DELETE'?'record.delete':'record.update',collection,recordId); return json({ok:true});
  }
  if(url.pathname==='/api/backup'&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่สำรองข้อมูลได้'},403);
    const data=await readState(env), id=randomToken(12), key=`backups/${new Date().toISOString().replace(/[:.]/g,'-')}-${id}.json`;
    await env.BUCKET.put(key,JSON.stringify({format:'maintenance-v2-backup',version:1,createdAt:new Date().toISOString(),createdBy:user.email,state:data.state}),{httpMetadata:{contentType:'application/json'}});
    await env.DB.prepare(`INSERT INTO app_backups(id,object_key,note) VALUES(?,?,?)`).bind(id,key,'Admin backup').run(); await audit(env,user,'backup.create'); return json({ok:true,id,key});
  }
  if(url.pathname==='/api/backups'&&method==='GET') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้น'},403);
    const rows=await env.DB.prepare(`SELECT id,object_key,created_at,note FROM app_backups ORDER BY created_at DESC LIMIT 50`).all(); return json({items:rows.results||[]});
  }
  const restore=url.pathname.match(/^\/api\/backup\/([^/]+)\/restore$/);
  if(restore&&method==='POST') {
    if(user.role!=='admin') return json({error:'เฉพาะ Admin เท่านั้นที่กู้คืนข้อมูลได้'},403);
    const row=await env.DB.prepare(`SELECT object_key FROM app_backups WHERE id=?`).bind(restore[1]).first(); if(!row) return json({error:'Backup not found'},404);
    const obj=await env.BUCKET.get(row.object_key); if(!obj) return json({error:'Backup file missing'},404);
    const payload=await obj.json(); if(payload?.format!=='maintenance-v2-backup'||!payload.state) return json({error:'Invalid backup file'},400);
    const next=mergeState(payload.state); await mutateStateCAS(env,()=>next); await audit(env,user,'backup.restore',null,restore[1]); return json({ok:true});
  }
  return json({error:'Not found'},404);
}
export default {
  async fetch(request, env) {
    const url=new URL(request.url);
    if(url.pathname.startsWith('/api/')||url.pathname==='/auth/callback') {
      try { return await routeApi(request,env,url); } catch(e) { return json({error:'Internal server error'},500); }
    }
    if(url.pathname==='/logout') return Response.redirect(url.origin+'/',303);
    const site = await env.BUCKET.get('__maintenance_site/index.html');
    if (!site) return new Response('Maintenance UI asset is missing', { status: 503 });
    return new Response(site.body, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });
  }
};