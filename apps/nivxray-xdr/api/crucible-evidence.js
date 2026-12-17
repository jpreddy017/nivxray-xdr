// Private analysis stays at the station. This endpoint accepts hashes and minimized signed observations only.
import {getCache} from "@vercel/functions";
import {createHash,createPublicKey,verify,randomBytes,createCipheriv,createDecipheriv} from "node:crypto";

const scope = process.env.NIVX_PRODUCT_SCOPE;
const site = {edr:"edr.nivxforge.com",xdr:"xdr.nivxforge.com"}[scope];
const sha = x => createHash("sha256").update(x).digest("hex");
const validHash = x => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
const exact = (x, fields) => !!x && typeof x === "object" && !Array.isArray(x) &&
  Object.keys(x).sort().join("|") === fields.split(" ").sort().join("|");
const now = () => Math.floor(Date.now()/1000);
const reply = (status,body) => Response.json(body,{status,headers:{
  "Cache-Control":"private, no-store, max-age=0","Vercel-CDN-Cache-Control":"no-store",
  "X-Content-Type-Options":"nosniff","Vary":"Authorization, X-Tenant-Id, X-NivX-SHA256"
}});
const refuse = (status,error) => reply(status,{error});
const schema = "nivx.crucible.handoff.v1";
async function json(source, limit) {
  if (!/^application\/json(?:\s*;|$)/i.test(source.headers.get("content-type")||"") ||
      Number(source.headers.get("content-length")) > limit) throw Error();
  const r=source.body.getReader(), chunks=[];
  try {
    for (;;) {
      const {value,done}=await r.read();
      if (done) break;
      limit-=value.byteLength;
      if(limit<0) throw Error();
      chunks.push(value);
    }
  } finally { await r.cancel(); }
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
}
async function authority(auth, tenant) {
  const read = async path => {
    const response = await fetch("https://nivxray.nivxforge.com/api/xdr/rbac/"+path,{
      headers:{Authorization:auth, "X-Tenant-Id":tenant, Accept:"application/json"},
      signal:AbortSignal.timeout(7500),cache:"no-store",redirect:"error",
    });
    if([401,403].includes(response.status)) return null;
    if(response.status!==200) throw Error();
    const envelope=await json(response,262144);
    if(envelope?.ok!==true || !envelope.data) throw Error();
    return envelope.data;
  };
  const [ctx,grants] = await Promise.all([read("session-context"),read("me/effective")]);
  const s=ctx?.tenant_scope;
  if(!ctx?.principal?.email || ctx.principal.email!==grants?.principal ||
     s?.authorized!==true || !Array.isArray(ctx.authorized_customers) ||
     ctx.authorized_customers.filter(c=>c?.customer===tenant).length!==1 ||
     !Array.isArray(grants.permissions) || !grants.permissions.includes("evidence.read") ||
     !grants.permissions.includes("incidents.read")) return false;
  if (grants.cross_tenant===true && grants.basis==="CROSS_TENANT_ADMIN_ROLE" &&
      s.authority_scope==="PLATFORM" && s.all_tenants===true) return true;
  return grants.tenant===tenant && grants.cross_tenant===false && grants.basis==="TENANT_SCOPED_RBAC_GRANT" &&
    s.authority_scope==="CUSTOMER" && s.all_tenants===false &&
    Array.isArray(s.tenant_ids) && s.tenant_ids.includes(tenant) &&
    Array.isArray(grants.scopes) && grants.scopes.length===0;
}
function station(tenant) {
  const env=JSON.parse(process.env.NIVX_CRUCIBLE_STATION||"null");
  if(!env || env.tenant!==tenant || !validHash(env.approved) ||
     !/^[\w-]{43}$/.test(env.public_key) || !/^[\w-]{43}$/.test(env.cache_key)) return null;
  const key=createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:env.public_key}});
  const signed = (data,sig) => typeof sig==="string" && /^[\w-]{86}$/.test(sig) &&
    Buffer.from(sig,"base64url").toString("base64url")===sig &&
    verify(null,Buffer.from(data),key,Buffer.from(sig,"base64url"));
  return {signed,approved:env.approved,secret:Buffer.from(env.cache_key,"base64url")};
}
function authentic(record,signer,tenant,hash) {
  if(!exact(record,"payload signature")) return false;
  const p=record.payload;
  return exact(p,"schema tenant sha256 job_id report_sha256 verdict clamav daily completed_at issued_at expires_at") &&
    p.schema==="nivx.crucible.static.receipt.v1" && p.tenant===tenant && p.sha256===hash &&
    typeof p.job_id==="string" && /^[0-9a-f]{32}$/.test(p.job_id) && validHash(p.report_sha256) &&
    p.verdict==="INCONCLUSIVE" && ((p.clamav==="NO_FINDINGS" &&
    Number.isSafeInteger(p.daily) && p.daily>0) || (p.clamav==="DATABASE_STALE" && p.daily===null)) &&
    [p.issued_at,p.expires_at,p.completed_at].every(Number.isSafeInteger) &&
    p.completed_at>0 && p.completed_at<=p.issued_at && p.completed_at>=p.issued_at-900 && p.issued_at<=now()+30 &&
    p.expires_at===p.issued_at+600 && p.expires_at>now() &&
    signer.signed(JSON.stringify(p,Object.keys(p).sort()),record.signature);
}
// The cache is ephemeral. Loss or expiry never means clean, and cannot start a job.
function channel(tenant,hash,secret) {
  const cache=getCache();
  const address=type=>sha(JSON.stringify([schema,scope,tenant,hash,type]));
  return {
    async get(type){
      const k=address(type), encoded=await cache.get(k);
      if(encoded==null) return null;
      const raw=Buffer.from(encoded,"base64url");
      const decipher=createDecipheriv("aes-256-gcm",secret,raw.subarray(0,12));
      decipher.setAAD(Buffer.from(k));
      decipher.setAuthTag(raw.subarray(12,28));
      const data=JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)),decipher.final()]).toString());
      return data.until>now()?data.value:null;
    },
    async put(type,value,until){
      const k=address(type), iv=randomBytes(12), cipher=createCipheriv("aes-256-gcm",secret,iv);
      cipher.setAAD(Buffer.from(k));
      const bytes=Buffer.concat([cipher.update(JSON.stringify({until,value})),cipher.final()]);
      const item=Buffer.concat([iv,cipher.getAuthTag(),bytes]).toString("base64url");
      await cache.set(k,item,{ttl:Math.max(1,until-now()),name:"crucible-audit"});
      if(await cache.get(k)!==item) throw Error();
    }
  };
}
async function handle(request){
  const headers=request.headers, url=new URL(request.url), origin="https://"+site;
  if(!["edr","xdr"].includes(scope) || process.env.VERCEL_ENV!=="production" ||
     url.origin!==origin || (headers.has("host") && headers.get("host")!==site))
    return refuse(404,"PRODUCTION_ONLY");
  const tenant=headers.get("x-tenant-id")||"", hash=headers.get("x-nivx-sha256")||"";
  const isStation=headers.has("x-nivx-station");
  const auth=headers.get("authorization")||"";
  if (!isStation && !/^Bearer [\w.~\-]{12,8192}$/i.test(auth)) return refuse(401,"SESSION_REQUIRED");
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(tenant) || tenant.toLowerCase()==="default" ||
      (headers.has("origin") && headers.get("origin")!==origin) ||
      (headers.has("sec-fetch-site") && headers.get("sec-fetch-site")!=="same-origin"))
    return refuse(403,"CUSTOMER_REQUIRED");
  if (!validHash(hash) || url.search || !["GET","POST"].includes(request.method))
    return refuse(400,"INVALID_LOOKUP");
  let body;
  if(request.method==="POST"){
    try { body=await json(request,3072); } catch { return refuse(400,"INVALID_MESSAGE"); }
  } else if(isStation || request.body) return refuse(400,"INVALID_MESSAGE");
  const result=(state,data={})=>reply(200,{schema,tenant,sha256:hash,state,enforcement:"DISABLED",...data});
  try {
    if(!isStation && !await authority(auth,tenant)) return refuse(403,"EVIDENCE_SCOPE_REQUIRED");
    const signer=station(tenant);
    if(!signer) return isStation?refuse(403,"UNAUTHORIZED_STATION"):result("unavailable");
    const eligible=hash===signer.approved;
    if(isStation){
      if(auth || headers.has("origin") || !eligible || !["poll","deliver"].includes(body?.action) ||
         !exact(body,body.action==="poll"?"action issued_at":"action issued_at receipt") ||
         !Number.isSafeInteger(body.issued_at) || Math.abs(now()-body.issued_at)>60 ||
         !signer.signed(JSON.stringify([schema,scope,body.action,tenant,hash,body.issued_at,
           body.receipt?.signature||""]),headers.get("x-nivx-station"))) return refuse(403,"UNAUTHORIZED_STATION");
    }else if(request.method==="POST" && (scope!=="edr" || !eligible || !exact(body,"action") ||
      body.action!=="request" || headers.get("origin")!==origin)) return refuse(403,"POLICY_DENIED");
    if(!eligible) return result("outside_policy");
    const c=channel(tenant,hash,signer.secret);
    const saved=await c.get("receipt");
    if(saved && !authentic(saved,signer,tenant,hash)) return refuse(502,"INVALID_EVIDENCE");
    if(isStation && body.action==="deliver"){
      const rec=body.receipt;
      if(!authentic(rec,signer,tenant,hash)) return refuse(422,"INVALID_EVIDENCE");
      if(saved && saved.signature!==rec.signature) return refuse(409,"EXISTING_RECEIPT");
      if(!saved && scope==="edr"){
        const approval=await c.get("request");
        if(!approval || rec.payload.issued_at<approval.requested_at-30)
          return refuse(409,"NO_CURRENT_REQUEST");
      }
      if(!saved) await c.put("receipt",rec,rec.payload.expires_at);
      return result("delivered",{report_sha256:rec.payload.report_sha256,duplicate:!!saved});
    }
    if(saved) return isStation?result("delivered"):result("verified",{report:saved.payload});
    let pending=await c.get("request");
    if(!pending && !isStation && request.method==="POST"){
      const start=now();
      pending={requested_at:start,expires_at:start+600};
      await c.put("request",pending,pending.expires_at);
    }
    if(pending) return result("requested",pending);
    return result(scope==="edr"?"eligible":"waiting");
  } catch { return refuse(503,"SOURCE_UNAVAILABLE"); }
}
export const GET=handle;
export const POST=handle;
