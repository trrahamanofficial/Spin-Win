const COOKIE = "sw_admin";
const COOKIE_PATH = "/api/admin";
const URL = "https://abyvgkamlpcqxdbkbzwg.supabase.co";
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
function bytesToHex(bytes){return [...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function signature(value, secret){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return bytesToHex(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(value)));
}
async function validSession(request,env){
  const raw=(request.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="))?.slice(COOKIE.length+1);
  if(!raw||!env.ADMIN_PASSWORD)return false;
  const [exp,sig]=raw.split(".");
  if(!/^\d+$/.test(exp||"")||Number(exp)<Math.floor(Date.now()/1000))return false;
  const expected=await signature(exp,env.ADMIN_PASSWORD);
  if(!sig||sig.length!==expected.length)return false;
  let diff=0;for(let i=0;i<sig.length;i++)diff|=sig.charCodeAt(i)^expected.charCodeAt(i);
  return diff===0;
}
async function db(env,path,method="GET",body){
  if(!env.SUPABASE_SERVICE_ROLE_KEY)throw new Error("Server database key is not configured.");
  const r=await fetch(URL+"/rest/v1/"+path,{method,headers:{"apikey":env.SUPABASE_SERVICE_ROLE_KEY,"Authorization":"Bearer "+env.SUPABASE_SERVICE_ROLE_KEY,"Content-Type":"application/json","Prefer":"return=representation"},...(body===undefined?{}:{body:JSON.stringify(body)})});
  const data=await r.json().catch(()=>null);
  if(!r.ok)throw new Error(data?.message||data?.error||"Database request failed.");
  return data;
}
export async function onRequest({request,env}){
  try{
    const body=request.method==="GET"?{}:await request.json().catch(()=>({}));
    if(request.method==="POST"&&body.action==="login"){
      const pin=String(body.pin||"");
      if(!/^\d{8}$/.test(pin)||!env.ADMIN_PASSWORD||pin!==env.ADMIN_PASSWORD)return json({error:"Incorrect 8-digit PIN."},401);
      const exp=String(Math.floor(Date.now()/1000)+3600);
      const sig=await signature(exp,env.ADMIN_PASSWORD);
      return json({ok:true},200,{"set-cookie":COOKIE+"="+exp+"."+sig+"; HttpOnly; Secure; SameSite=Strict; Path="+COOKIE_PATH+"; Max-Age=3600"});
    }
    if(request.method==="POST"&&body.action==="logout")return json({ok:true},200,{"set-cookie":COOKIE+"=; HttpOnly; Secure; SameSite=Strict; Path="+COOKIE_PATH+"; Max-Age=0"});
    if(request.method==="GET"&&!await validSession(request,env)){
      const [settings,rewards]=await Promise.all([db(env,"app_settings?select=id,spin_mode,daily_spin_limit,minimum_redeem_points&id=eq.1"),db(env,"rewards?select=id,title,description,icon,reward_type,points_value,weight,active&active=eq.true&order=created_at")]);
      return json({settings:settings?.[0]||{spin_mode:"limited",daily_spin_limit:50},rewards:rewards||[]});
    }
    if(!await validSession(request,env))return json({error:"Admin session required."},401);
    if(request.method==="GET"){
      const [settings,rewards,requests]=await Promise.all([db(env,"app_settings?select=id,spin_mode,daily_spin_limit,minimum_redeem_points&id=eq.1"),db(env,"rewards?select=id,title,description,icon,reward_type,points_value,weight,active&active=eq.true&order=created_at"),db(env,"redemption_requests?select=id,display_name,points_requested,status,created_at&order=created_at.desc&limit=100")]);
      return json({settings:settings?.[0]||{spin_mode:"limited",daily_spin_limit:50},rewards:rewards||[],requests:requests||[]});
    }
    if(request.method==="POST"&&body.action==="saveMinimumRedeem"){
      const minimum=Math.max(0,Math.min(1000000000,Math.floor(Number(body.minimum_redeem_points)||0)));
      const rows=await db(env,"app_settings?id=eq.1","PATCH",{minimum_redeem_points:minimum,updated_at:new Date().toISOString()});
      return json({ok:true,settings:rows?.[0]});
    }
    if(request.method==="POST"&&body.action==="saveSettings"){
      const mode=body.spin_mode==="unlimited"?"unlimited":"limited";
      const limit=Math.max(1,Math.min(100000,Math.floor(Number(body.daily_spin_limit)||1)));
      const rows=await db(env,"app_settings?id=eq.1","PATCH",{spin_mode:mode,daily_spin_limit:limit,updated_at:new Date().toISOString()});
      return json({ok:true,settings:rows?.[0]});
    }
    if(request.method==="POST"&&body.action==="addReward"){
      const title=String(body.title||"").trim().slice(0,100);
      if(!title)return json({error:"Enter a reward title."},400);
      const row={title,icon:String(body.icon||"🎁").slice(0,16),description:String(body.description||"").slice(0,300),reward_type:["points","badge","digital"].includes(body.reward_type)?body.reward_type:"points",points_value:Math.max(0,Math.floor(Number(body.points_value)||0)),weight:Math.max(1,Math.min(100000,Number(body.weight)||1)),active:true};
      const rows=await db(env,"rewards","POST",row);return json({ok:true,reward:rows?.[0]});
    }
    if(request.method==="PATCH"&&body.action==="updateRedemption"){
      const id=String(body.id||"");
      const status=body.status==="approved"?"approved":body.status==="rejected"?"rejected":"";
      if(!/^[0-9a-f-]{36}$/i.test(id)||!status)return json({error:"Invalid redemption request."},400);
      const rows=await db(env,"redemption_requests?id=eq."+encodeURIComponent(id),"PATCH",{status});
      return json({ok:true,request:rows?.[0]});
    }
    if(request.method==="PATCH"&&body.action==="updateReward"){
      const id=String(body.id||"");
      if(!/^[0-9a-f-]{36}$/i.test(id))return json({error:"Invalid reward."},400);
      const patch=body.active===false?{active:false}:{points_value:Math.max(0,Math.floor(Number(body.points_value)||0))};
      const rows=await db(env,"rewards?id=eq."+encodeURIComponent(id),"PATCH",patch);
      return json({ok:true,reward:rows?.[0]});
    }
    return json({error:"Method not allowed."},405);
  }catch(e){return json({error:e.message||"Server error."},500)}
}