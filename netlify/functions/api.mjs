import { getStore } from "@netlify/blobs";
import { createHmac, timingSafeEqual } from "node:crypto";

const store = getStore("udith-store-data");
const DEFAULT = {
  ids: [],
  likes: [],
  glory: [],
  settings: {
    heading: "Your Gaming Marketplace.",
    description: "Rare Free Fire IDs, profile likes and Guild Glory packages — all in one place.",
    wa1: "",
    wa2: "",
    footer: "UDITH STORE"
  },
  orders: []
};
const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const response = (data, status=200, extra={}) => new Response(JSON.stringify(data), {status, headers:{...headers,...extra}});
const secret = () => process.env.SESSION_SECRET || "";
function sign(value){return createHmac("sha256",secret()).update(value).digest("base64url")}
function cookieValue(req){return (req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("udith_session="))?.slice("udith_session=".length)||""}
function authenticated(req){
  if(!secret()) return false;
  const raw=cookieValue(req); if(!raw)return false;
  const [payload,sig]=raw.split("."); if(!payload||!sig)return false;
  const expected=sign(payload);
  try { if(!timingSafeEqual(Buffer.from(sig),Buffer.from(expected)))return false; const data=JSON.parse(Buffer.from(payload,"base64url").toString()); return data.exp>Date.now(); } catch{return false}
}
async function readData(){return await store.get("store.json",{type:"json"})||structuredClone(DEFAULT)}
async function writeData(data){await store.setJSON("store.json",data);return data}
export default async (req, context) => {
  const pathname=new URL(req.url).pathname;
  const marker=pathname.lastIndexOf("/api/");
  const path=marker>=0?pathname.slice(marker+5):pathname.replace(/^\/api\/?/,"");
  if(req.method==="OPTIONS")return new Response(null,{status:204,headers:{"access-control-allow-origin":new URL(req.url).origin,"access-control-allow-credentials":"true","access-control-allow-headers":"content-type","access-control-allow-methods":"GET,POST,PUT,OPTIONS"}});
  try{
    if(path==="login"&&req.method==="POST"){
      const configured=process.env.ADMIN_PASSWORD;
      const body=await req.json();
      if(!configured)return response({error:"Admin password is not configured in Netlify environment variables."},503);
      if(typeof body.password!=="string"||body.password!==configured)return response({error:"Incorrect password."},401);
      if(!secret())return response({error:"SESSION_SECRET is not configured in Netlify environment variables."},503);
      const payload=Buffer.from(JSON.stringify({exp:Date.now()+1000*60*60*8})).toString("base64url");
      const value=payload+"."+sign(payload);
      return response({ok:true},200,{"set-cookie":`udith_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`});
    }
    if(path==="logout"&&req.method==="POST")return response({ok:true},200,{"set-cookie":"udith_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"});
    if(path==="store"&&req.method==="GET"){
      const data=await readData();
      return response({ids:data.ids,likes:data.likes,glory:data.glory,settings:data.settings});
    }
    if(path==="orders"&&req.method==="POST"){
      const body=await req.json(); if(!body.kind||!body.item)return response({error:"Missing order details."},400);
      const data=await readData();data.orders.push({kind:String(body.kind).slice(0,80),item:String(body.item).slice(0,160),createdAt:new Date().toISOString()});
      if(data.orders.length>300)data.orders=data.orders.slice(-300);
      await writeData(data);return response({ok:true});
    }
    if(path==="admin/store"){
      if(!authenticated(req))return response({error:"Please log in again."},401);
      if(req.method==="GET")return response(await readData());
      if(req.method==="PUT"){
        const patch=await req.json();const data=await readData();
        for(const key of ["ids","likes","glory","settings"])if(Object.hasOwn(patch,key))data[key]=patch[key];
        await writeData(data);return response({ok:true});
      }
    }
    return response({error:"Not found."},404);
  }catch(e){console.error(e);return response({error:"Server error. Please try again."},500)}
};
