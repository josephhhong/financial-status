import { DurableObject } from "cloudflare:workers";

const headers = {"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY"};
const json=(value,status=200)=>Response.json(value,{status,headers});
const decode=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")),c=>c.charCodeAt(0));
const parse=s=>JSON.parse(new TextDecoder().decode(decode(s)));
let keyCache;
async function accessDenialReason(request, env) {
  const issuer = env.TEAM_DOMAIN?.trim().replace(/\/$/, "");
  const audience = env.POLICY_AUD?.trim();
  const allowedEmails = (env.ALLOWED_EMAILS ?? "").split(",")
    .map(email => email.trim().toLowerCase()).filter(Boolean);
  const missingBindings = [];
  if (!issuer) missingBindings.push("TEAM_DOMAIN");
  if (!audience) missingBindings.push("POLICY_AUD");
  if (!allowedEmails.length) missingBindings.push("ALLOWED_EMAILS");
  if (missingBindings.length) return `access_settings_missing: ${missingBindings.join(", ")}`;
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/i.test(issuer)) return "team_domain_invalid";

  const token = request.headers.get("Cf-Access-Jwt-Assertion")
    ?? request.headers.get("Cookie")?.match(/(?:^|;\s*)CF_Authorization=([^;]+)/)?.[1];
  if (!token) return "access_token_missing";
  if (token.length > 16000) return "access_token_invalid";

  try {
    const parts = token.split(".");
    if (parts.length !== 3) return "access_token_invalid";
    const [encodedHeader, encodedPayload, signature] = parts;
    const head = parse(encodedHeader);
    const payload = parse(encodedPayload);
    if (head.alg !== "RS256" || typeof head.kid !== "string") return "access_token_invalid";
    if (payload.iss !== issuer) return "access_issuer_mismatch";
    if (!Array.isArray(payload.aud) || !payload.aud.includes(audience)) return "access_audience_mismatch";
    const now = Date.now() / 1000;
    if (!Number.isFinite(payload.exp) || payload.exp <= now ||
        (payload.nbf !== undefined && (!Number.isFinite(payload.nbf) || payload.nbf > now + 30))) {
      return "access_token_time_invalid";
    }
    if (typeof payload.email !== "string" || !allowedEmails.includes(payload.email.toLowerCase())) {
      return "access_email_not_allowed";
    }

    if (!keyCache || keyCache.issuer !== issuer || keyCache.expires < Date.now() ||
        !keyCache.keys.some(key => key.kid === head.kid)) {
      try {
        const response = await fetch(issuer + "/cdn-cgi/access/certs", { redirect: "error" });
        if (!response.ok) return "access_keys_unavailable";
        const { keys } = await response.json();
        if (!Array.isArray(keys)) return "access_keys_unavailable";
        keyCache = { issuer, keys, expires: Date.now() + 300000 };
      } catch {
        return "access_keys_unavailable";
      }
    }
    const jwk = keyCache.keys.find(key => key.kid === head.kid && key.kty === "RSA");
    if (!jwk) return "access_signing_key_missing";
    const key = await crypto.subtle.importKey("jwk", jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const verified = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, decode(signature),
      new TextEncoder().encode(encodedHeader + "." + encodedPayload));
    return verified ? null : "access_signature_invalid";
  } catch {
    return "access_token_invalid";
  }
}
function validPlan(p){
  const str=x=>typeof x==="string",num=x=>typeof x==="number"&&Number.isFinite(x),bool=x=>typeof x==="boolean",date=x=>str(x)&&/^\d{4}-\d{2}-\d{2}$/.test(x)&&!Number.isNaN(Date.parse(x)),month=x=>str(x)&&/^\d{4}-(0[1-9]|1[0-2])$/.test(x);
  const rows=(v,types)=>Array.isArray(v)&&v.length<=3000&&v.every(row=>Array.isArray(row)&&types.every((f,i)=>f(row[i])));
  return p&&p.version===1&&str(p.label)&&date(p.base)&&date(p.end)&&p.end>=p.base&&["target","net"].includes(p.mode)&&["reserve","mortgage","rate","years","saving","paid"].every(k=>num(p[k]))&&str(p.notes)&&rows(p.assets,[str,num,bool,str])&&rows(p.costs,[str,num,bool,str])&&rows(p.events,[date,str,x=>["in","out","house"].includes(x),num,bool,str])&&rows(p.phases,[month,str,num,num,num,num,num,num,str])&&rows(p.checks,[str,bool])&&Array.isArray(p.raw)&&p.raw.every(s=>s&&str(s.name)&&Array.isArray(s.rows)&&s.rows.every(str));
}
export class PlanStore extends DurableObject {
  constructor(ctx,env){super(ctx,env);this.storage=ctx.storage;this.sql=ctx.storage.sql;this.sql.exec("CREATE TABLE IF NOT EXISTS plan (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, body TEXT NOT NULL, updated_at TEXT NOT NULL)");}
  async fetch(request){
    if(request.method==="GET"){
      const row=this.sql.exec("SELECT revision,body,updated_at FROM plan WHERE id=1").toArray()[0];
      return json(row?{revision:row.revision,plan:JSON.parse(row.body),updatedAt:row.updated_at}:{revision:0,plan:null,updatedAt:null});
    }
    if(request.method!=="PUT")return json({error:"method"},405);
    let data;try{const reader=request.body?.getReader();if(!reader)return json({error:"body"},400);let len=0;const chunks=[];while(true){const {done,value}=await reader.read();if(done)break;len+=value.byteLength;if(len>524288){await reader.cancel();return json({error:"too large"},413)}chunks.push(value)}const bytes=new Uint8Array(len);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length}data=JSON.parse(new TextDecoder().decode(bytes))}catch{return json({error:"invalid JSON"},400)}
    if(!Number.isSafeInteger(data?.revision)||data.revision<0||!validPlan(data.plan))return json({error:"invalid plan"},400);
    return this.storage.transactionSync(()=>{
      const row=this.sql.exec("SELECT revision FROM plan WHERE id=1").toArray()[0],revision=row?.revision??0;
      if(revision!==data.revision)return json({error:"revision conflict"},409);
      const updatedAt=new Date().toISOString(),next=revision+1;
      this.sql.exec("INSERT INTO plan(id,revision,body,updated_at) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,body=excluded.body,updated_at=excluded.updated_at",next,JSON.stringify(data.plan),updatedAt);
      return json({revision:next,updatedAt});
    });
  }
}
export default {
  async fetch(request,env){
    const denialReason = await accessDenialReason(request, env);
    if (denialReason) {
      console.warn("Cloudflare Access denied", denialReason);
      return new Response("Access denied. Configure Cloudflare Access and the authorized accounts.", { status: 403, headers });
    }
    const url=new URL(request.url);
    if(url.pathname==="/api/plan"){
      if(!["GET","PUT"].includes(request.method))return json({error:"method"},405);
      if(request.method==="PUT"&&(request.headers.get("Origin")!==url.origin||!request.headers.get("Content-Type")?.startsWith("application/json")))return json({error:"origin/content type"},403);
      const stub=env.PLAN.get(env.PLAN.idFromName("household-v1"));
      return stub.fetch(request);
    }
    if(!["GET","HEAD"].includes(request.method))return json({error:"method"},405);
    if(!["/","/index.html"].includes(url.pathname))return new Response("Not found",{status:404,headers});
    const r=await env.ASSETS.fetch(request),h=new Headers(r.headers);for(const [k,v] of Object.entries(headers))h.set(k,v);
    h.set("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    return new Response(r.body,{status:r.status,headers:h});
  }
};