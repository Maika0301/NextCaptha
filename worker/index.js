const json=(data,status=200,origin="")=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store",...(origin?{"Access-Control-Allow-Origin":origin,"Vary":"Origin","Access-Control-Allow-Headers":"Content-Type, Authorization","Access-Control-Allow-Methods":"POST, GET, OPTIONS"}:{})}});
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
const keyOk=s=>typeof s==="string"&&/^nc_[a-f0-9]{64}$/.test(s);
const validOrigin=s=>{try{const u=new URL(s);return u.protocol==="https:"&&u.origin===s;}catch{return false;}};
const validAdmin=(request,env)=>typeof env.ADMIN_TOKEN==="string"&&env.ADMIN_TOKEN.length>=32&&request.headers.get("Authorization")==="Bearer "+env.ADMIN_TOKEN;
export default {async fetch(req,env){
 const url=new URL(req.url),origin=req.headers.get("Origin")||"";
 if(url.pathname==="/health")return json({service:"NextCaptha",status:"ok",version:"0.1.0"});
 if(url.pathname.startsWith("/admin/")&&origin&&origin!==env.DASHBOARD_ORIGIN)return json({error:"origin_denied"},403);
 if(req.method==="OPTIONS")return origin&&validOrigin(origin)?json({},200,origin):json({error:"origin_denied"},403);
 if(url.pathname.startsWith("/admin/")&&!validAdmin(req,env))return json({error:"unauthorized"},401,origin);
 if(!["GET","POST","DELETE"].includes(req.method))return json({error:"method_not_allowed"},405,origin);
 if(req.method==="POST"){
  const len=Number(req.headers.get("Content-Length")||0);
  if(len>16000)return json({error:"payload_too_large"},413,origin);
 }
 try{return await env.REGISTRY.get(env.REGISTRY.idFromName("registry")).fetch(req);}catch{return json({error:"server_error"},500,origin);}
}};
export class Registry {
 constructor(ctx,env){this.ctx=ctx;this.env=env;this.sql=ctx.storage.sql;this.sql.exec("CREATE TABLE IF NOT EXISTS sites (key TEXT PRIMARY KEY, name TEXT NOT NULL, origin TEXT NOT NULL, secret_hash TEXT NOT NULL, turn_key TEXT NOT NULL, turn_secret TEXT NOT NULL)");this.sql.exec("CREATE TABLE IF NOT EXISTS tokens (digest TEXT PRIMARY KEY, site TEXT NOT NULL, expires INTEGER NOT NULL)");this.sql.exec("CREATE INDEX IF NOT EXISTS token_expiry ON tokens(expires)");this.sql.exec("CREATE TABLE IF NOT EXISTS rate (id TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)");}
 site(key){return this.sql.exec("SELECT * FROM sites WHERE key=?",key).toArray()[0];}
 async fetch(req){
  const url=new URL(req.url),origin=req.headers.get("Origin")||"",path=url.pathname,method=req.method;
  const reply=(obj,status=200)=>json(obj,status,origin&&validOrigin(origin)?origin:"");
  const admin=path.startsWith("/admin/");
  if(admin&&!validAdmin(req,this.env))return reply({error:"unauthorized"},401);
  if(path==="/admin/sites"&&method==="GET")return reply({sites:this.sql.exec("SELECT key,name,origin,turn_key FROM sites ORDER BY name").toArray()});
  if(method!=="POST")return reply({error:"not_found"},404);
  let b;try{const raw=await req.text();if(raw.length>16000)return reply({error:"payload_too_large"},413);b=JSON.parse(raw);if(!b||typeof b!=="object")throw Error();}catch{return reply({error:"invalid_json"},400);}
  if(path==="/admin/sites"){
   if(typeof b.name!=="string"||!b.name.trim()||b.name.length>100||!validOrigin(b.origin)||typeof b.turnstileSiteKey!=="string"||typeof b.turnstileSecret!=="string"||!b.turnstileSiteKey||!b.turnstileSecret||b.turnstileSiteKey.length>200||b.turnstileSecret.length>200)return reply({error:"invalid_registration"},400);
   const sitekey="nc_"+random(),secret="ncs_"+random();this.sql.exec("INSERT INTO sites VALUES(?,?,?,?,?,?)",sitekey,b.name.trim(),b.origin,await hash(secret),b.turnstileSiteKey,b.turnstileSecret);return reply({sitekey,secret,origin:b.origin},201);
  }
  if(path==="/admin/revoke"){
   if(!keyOk(b.sitekey))return reply({error:"invalid_key"},400);
   this.sql.exec("DELETE FROM sites WHERE key=?",b.sitekey);this.sql.exec("DELETE FROM tokens WHERE site=?",b.sitekey);return reply({success:true});
  }
  if(!keyOk(b.sitekey))return reply({error:"invalid_sitekey"},400);
  const site=this.site(b.sitekey);if(!site)return reply({error:"unknown_site"},404);
  const now=Date.now();this.sql.exec("DELETE FROM tokens WHERE expires<=?",now);this.sql.exec("DELETE FROM rate WHERE until<=?",now);
  if(path==="/widget"||path==="/token"){
   if(origin!==site.origin)return json({error:"origin_denied"},403);
   const bucket=await hash(site.key+":"+path+":"+(req.headers.get("CF-Connecting-IP")||"unknown"));
   const n=this.sql.exec("INSERT INTO rate VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET n=n+1 RETURNING n",bucket,now+60000).one().n;
   if(n>30)return reply({error:"rate_limited"},429);
   if(path==="/widget")return reply({turnstileSiteKey:site.turn_key,sitekey:site.key});
   if(typeof b.response!=="string"||b.response.length>2048||!b.response)return reply({error:"invalid_response"},400);
   let verification;try{const v=await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({secret:site.turn_secret,response:b.response})});verification=await v.json();}catch{return reply({error:"verification_unavailable"},503);}
   if(!verification.success||verification.hostname!==new URL(site.origin).hostname||verification.action!=="nextcaptha"||verification.cdata!==site.key)return reply({error:"challenge_failed"},403);
   if(!this.site(site.key))return reply({error:"revoked_site"},403);
   const token=random();this.sql.exec("INSERT INTO tokens VALUES(?,?,?)",await hash(token),site.key,Date.now()+120000);return reply({token,expiresIn:120});
  }
  if(path==="/siteverify"){
   if(typeof b.secret!=="string"||b.secret.length>100||await hash(b.secret)!==site.secret_hash)return json({success:false,error:"invalid_secret"},401);
   if(typeof b.response!=="string"||!/^[a-f0-9]{64}$/.test(b.response))return json({success:false,error:"invalid_token"},400);
   const digest=await hash(b.response);
   const found=this.sql.exec("DELETE FROM tokens WHERE digest=? AND site=? AND expires>? RETURNING digest",digest,site.key,Date.now()).toArray();
   return json(found.length?{success:true,hostname:new URL(site.origin).hostname}:{success:false,error:"invalid_or_expired_token"});
  }
  return reply({error:"not_found"},404);
 }
}
