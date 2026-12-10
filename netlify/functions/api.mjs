import { getStore } from "@netlify/blobs";
import { randomBytes, createHmac, timingSafeEqual, scrypt as scryptCb, randomInt } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb);
const store = getStore("secret-wishes-2026");
const KEY = "state";
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), { status, headers: { "content-type":"application/json; charset=utf-8", "cache-control":"no-store", ...headers } });
const read = async () => (await store.get(KEY, { type:"json" })) || { admin:null, participants:[], open:false, drawn:false };
const save = async s => store.setJSON(KEY, s);
const b64 = b => Buffer.from(b).toString("base64url");
const secret = () => process.env.SESSION_SECRET || "";
const sign = payload => {
  if (secret().length < 32) throw new Error("SESSION_SECRET doit contenir au moins 32 caractères.");
  const body=b64(JSON.stringify(payload));
  return body+"."+createHmac("sha256",secret()).update(body).digest("base64url");
};
const verify = token => {
  try {
    const [body,mac]=token.split(".");
    const expected=createHmac("sha256",secret()).update(body).digest();
    const actual=Buffer.from(mac,"base64url");
    if(actual.length!==expected.length || !timingSafeEqual(actual,expected)) return null;
    const p=JSON.parse(Buffer.from(body,"base64url").toString());
    return p.exp>Date.now()?p:null;
  } catch { return null; }
};
const setSessionCookie = (context, token) => context.cookies.set({
  name:"sw_session", value:token, path:"/", httpOnly:true, secure:true,
  sameSite:"strict", expires:new Date(Date.now()+12*60*60*1000)
});
const getSession = (request, context) => {
  const bearer=(request.headers.get("authorization")||"").match(/^Bearer\s+(.+)$/i)?.[1];
  const stored=context?.cookies?.get("sw_session");
  const contextToken=typeof stored==="string" ? stored : stored?.value;
  const headerToken=(request.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("sw_session="))?.slice(11);
  const token=bearer || contextToken || headerToken;
  return token ? verify(token) : null;
};
const hash = async value => {
  const salt=randomBytes(16);
  const derived=await scrypt(value,salt,64);
  return salt.toString("hex")+":"+Buffer.from(derived).toString("hex");
};
const matches = async (value, stored) => {
  try {
    const [salt,hex]=stored.split(":");
    const derived=Buffer.from(await scrypt(value,Buffer.from(salt,"hex"),64));
    const expected=Buffer.from(hex,"hex");
    return derived.length===expected.length && timingSafeEqual(derived,expected);
  } catch { return false; }
};
const body = async request => { try { return await request.json(); } catch { return {}; } };
const randomCode = () => randomBytes(5).toString("hex").toUpperCase();
const adminOnly = s => s?.role==="admin";
const participantOnly = s => s?.role==="participant";

export default async (event, context) => {
  try {
    const path=new URL(event.url).pathname.replace(/^\/.netlify\/functions\/api\/?/,"").replace(/^api\/?/,"");
    const method=event.method;
    if(method==="OPTIONS") return new Response(null,{status:204});
    if(method==="GET" && path==="debug") {
      const auth=(event.headers.get("authorization")||"").match(/^Bearer\\s+(.+)$/i);
      const bearer=auth?.[1] || null;
      const session=bearer ? verify(bearer) : null;
      const cookie=(event.headers.get("cookie")||"").includes("sw_session=");
      console.log("SW_DIAGNOSTIC", JSON.stringify({method,path,authorizationPresent:!!event.headers.get("authorization"),bearerPresent:!!bearer,sessionValid:!!session,role:session?.role||null,cookiePresent:cookie,sessionSecretConfigured:secret().length>=32}));
      return json({ok:true,authorizationPresent:!!event.headers.get("authorization"),bearerPresent:!!bearer,sessionValid:!!session,role:session?.role||null,cookiePresent:cookie,sessionSecretConfigured:secret().length>=32});
    }
    console.log("SW_REQUEST", JSON.stringify({method,path,authorizationPresent:!!event.headers.get("authorization")}));
    if(method==="GET" && path==="status") {
      const s=await read();
      return json({configured:!!s.admin, participants:s.participants.length, open:s.open, drawn:s.drawn});
    }
    if(method==="POST" && path==="setup") {
      const input=await body(event); const s=await read();
      if(s.admin) return json({error:"Le compte administrateur est déjà configuré."},409);
      if(!process.env.ADMIN_SETUP_KEY || String(input.setupKey||"")!==process.env.ADMIN_SETUP_KEY) return json({error:"Clé d'installation incorrecte."},403);
      if(typeof input.password!=="string" || input.password.length<10) return json({error:"Choisis un mot de passe d'au moins 10 caractères."},400);
      s.admin=await hash(input.password); await save(s);
      return json({ok:true});
    }
    if(method==="POST" && path==="login") {
      const input=await body(event); console.log("SW_LOGIN_ATTEMPT", JSON.stringify({role:input.role||"participant"})); const s=await read();
      if(input.role==="admin") {
        if(!s.admin || !await matches(String(input.password||""),s.admin)) return json({error:"Identifiants incorrects."},401);
        const token=sign({role:"admin",exp:Date.now()+12*3600*1000});
        setSessionCookie(context,token);
        return json({ok:true,role:"admin",token});
      }
      const code=String(input.code||"").trim().toUpperCase();
      if(!code) return json({error:"Entre ton code personnel."},400);
      let found=null;
      for(const p of s.participants) if(await matches(code,p.codeHash)) { found=p; break; }
      if(!found) return json({error:"Code personnel incorrect."},401);
      const token=sign({role:"participant",id:found.id,exp:Date.now()+12*3600*1000});
      setSessionCookie(context,token);
      return json({ok:true,role:"participant",token});
    }
    if(method==="POST" && path==="logout") { context.cookies.delete("sw_session"); return json({ok:true}); }
    const session=getSession(event,context);
    console.log("SW_AUTH_CHECK", JSON.stringify({method,path,sessionValid:!!session,role:session?.role||null,authorizationPresent:!!event.headers.get("authorization")}));
    if(method==="GET" && path==="me") {
      if(!session) return json({authenticated:false});
      if(adminOnly(session)) return json({authenticated:true,role:"admin"});
      if(participantOnly(session)) {
        const s=await read(); const p=s.participants.find(x=>x.id===session.id);
        if(!p) return json({authenticated:false});
        return json({authenticated:true,role:"participant",name:p.name,recipient:s.drawn && s.open?p.recipient:null,drawn:s.drawn,open:s.open});
      }
      return json({authenticated:false});
    }
    if(!adminOnly(session)) return json({error:"Accès administrateur requis."},401);
    const s=await read();
    if(method==="GET" && path==="admin/participants") return json({participants:s.participants.map(p=>({id:p.id,name:p.name,hasAssignment:!!p.recipient})),open:s.open,drawn:s.drawn});
    if(method==="POST" && path==="admin/participants") {
      const input=await body(event); const name=String(input.name||"").trim();
      if(name.length<2 || name.length>80) return json({error:"Le nom doit contenir entre 2 et 80 caractères."},400);
      if(s.drawn) return json({error:"Réinitialise le tirage avant d'ajouter un participant."},409);
      if(s.participants.some(p=>p.name.toLowerCase()===name.toLowerCase())) return json({error:"Ce participant existe déjà."},409);
      const code=randomCode(); s.participants.push({id:randomBytes(12).toString("hex"),name,codeHash:await hash(code),recipient:null});
      await save(s); return json({ok:true,code,name});
    }
    if(method==="DELETE" && path.startsWith("admin/participants/")) {
      if(s.drawn) return json({error:"Réinitialise le tirage avant de modifier la liste."},409);
      const id=path.split("/").pop(); s.participants=s.participants.filter(p=>p.id!==id); await save(s); return json({ok:true});
    }
    if(method==="POST" && path==="admin/draw") {
      if(s.participants.length<2) return json({error:"Il faut au moins deux participants."},400);
      if(s.drawn) return json({error:"Le tirage a déjà été effectué. Réinitialise-le pour recommencer."},409);
      const shuffled=[...s.participants];
      let valid=false;
      for(let tries=0;tries<1000 && !valid;tries++){
        for(let i=shuffled.length-1;i>0;i--){const j=randomInt(i+1);[shuffled[i],shuffled[j]]=[shuffled[j],shuffled[i]];}
        valid=shuffled.every((p,i)=>p.id!==s.participants[i].id);
      }
      if(!valid) return json({error:"Impossible de produire un tirage valide."},500);
      s.participants.forEach((p,i)=>{p.recipient=shuffled[i].name;});
      s.drawn=true; s.open=true; await save(s); return json({ok:true});
    }
    if(method==="POST" && path==="admin/state") {
      const input=await body(event);
      if(typeof input.open==="boolean") s.open=input.open;
      await save(s); return json({ok:true,open:s.open});
    }
    if(method==="POST" && path==="admin/reset") {
      s.open=false; s.drawn=false; s.participants.forEach(p=>p.recipient=null); await save(s); return json({ok:true});
    }
    return json({error:"Route introuvable."},404);
  } catch (e) {
    return json({error:e.message||"Erreur serveur."},500);
  }
};