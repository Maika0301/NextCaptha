window.NextCaptha={async render(target,{api,sitekey,onSuccess,onError}){
 const el=typeof target==="string"?document.querySelector(target):target;
 if(!el)throw Error("Widget container not found");
 const base=new URL(api);if(base.protocol!=="https:")throw Error("HTTPS required");
 const call=async(path,data)=>{const r=await fetch(base.origin+path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});const j=await r.json();if(!r.ok)throw Error(j.error||"Request failed");return j;};
 el.replaceChildren();const box=document.createElement("div");const label=document.createElement("div");label.textContent="NextCaptha • セキュリティ認証";label.style.cssText="font:600 12px system-ui;color:#697487;margin:6px 0";el.append(label,box);
 try{
  const config=await call("/widget",{sitekey});
  if(!window.turnstile){window.__nextCapthaLoad ||= new Promise((resolve,reject)=>{const s=document.createElement("script");s.src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";s.onload=resolve;s.onerror=reject;document.head.append(s);});await window.__nextCapthaLoad;}
  const id=turnstile.render(box,{sitekey:config.turnstileSiteKey,action:"nextcaptha",cData:sitekey,callback:async response=>{try{const result=await call("/token",{sitekey,response});onSuccess?.(result.token);}catch(e){onError?.(e);}}, "error-callback":()=>onError?.(Error("認証エラー")), "expired-callback":()=>onError?.(Error("認証期限切れ"))});
  return {reset:()=>turnstile.reset(id),remove:()=>turnstile.remove(id)};
 }catch(e){label.textContent="認証を開始できません";onError?.(e);throw e;}
}};