import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scrypt=promisify(scryptCb),root=resolve(fileURLToPath(new URL('.',import.meta.url))),usersFile=resolve(root,'users.json');
const users=JSON.parse(await readFile(usersFile,'utf8'));
const sessions=new Map(),attempts=new Map(),production=process.env.NODE_ENV==='production';
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json; charset=utf-8'};
function headers(res){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');res.setHeader('Content-Security-Policy',"default-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'");if(production)res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');}
function send(res,status,data,type='application/json; charset=utf-8'){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store'});res.end(type.startsWith('application/json')?JSON.stringify(data):data)}
function cookie(req,name){return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)||''}
function clientIp(req){return req.socket.remoteAddress||'unknown'}
function tooMany(key){let a=attempts.get(key),now=Date.now();if(!a||now-a.start>15*60_000){attempts.set(key,{start:now,count:1});return false}a.count++;return a.count>10}
function clearAttempts(key){attempts.delete(key)}
async function body(req){let chunks=[],size=0;for await(const chunk of req){size+=chunk.length;if(size>4096)throw new Error('large');chunks.push(chunk)}return JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}')}
function secureOrigin(req){const origin=req.headers.origin;if(!origin)return false;let actual;try{actual=new URL(origin)}catch{return false}const forwarded=production&&req.headers['x-forwarded-proto']==='https';const scheme=forwarded||req.socket.encrypted?'https':'http';return actual.host===req.headers.host&&actual.protocol===scheme+':'}
async function verify(user,password){if(!user||!password||password.length>256)return null;const name=String(user).toLowerCase(),record=users[name];if(!record)return null;const got=await scrypt(String(password),Buffer.from(record.salt,'hex'),64);const expected=Buffer.from(record.hash,'hex');return expected.length===got.length&&timingSafeEqual(got,expected)?{username:name,role:record.role,name:record.name}:null}
const server=createServer(async(req,res)=>{headers(res);const url=new URL(req.url,'http://localhost');
 try{
  if(url.pathname==='/api/login'&&req.method==='POST'){
   if(!secureOrigin(req))return send(res,403,{error:'Solicitud no válida'});
   const data=await body(req),key=clientIp(req)+':'+String(data.username||'').toLowerCase();
   if(tooMany(key))return send(res,429,{error:'Demasiados intentos. Espera 15 minutos.'});
   const user=await verify(data.username,data.password);if(!user)return send(res,401,{error:'Usuario o contraseña incorrectos'});
   clearAttempts(key);const sid=randomBytes(32).toString('base64url');sessions.set(createHash('sha256').update(sid).digest('hex'),{user,expires:Date.now()+8*60*60_000});
   res.setHeader('Set-Cookie','sid='+sid+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800'+(production?'; Secure':''));return send(res,200,{user});
  }
  if(url.pathname==='/api/logout'&&req.method==='POST'){
   if(!secureOrigin(req))return send(res,403,{error:'Solicitud no válida'});
   const sid=cookie(req,'sid');if(sid)sessions.delete(createHash('sha256').update(sid).digest('hex'));
   res.setHeader('Set-Cookie','sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'+(production?'; Secure':''));return send(res,200,{ok:true});
  }
  if(url.pathname==='/api/me'&&req.method==='GET'){
   const sid=cookie(req,'sid'),session=sid&&sessions.get(createHash('sha256').update(sid).digest('hex'));
   if(!session||session.expires<Date.now()){if(session)sessions.delete(createHash('sha256').update(sid).digest('hex'));return send(res,401,{error:'Sesión no iniciada'})}
   return send(res,200,{user:session.user});
  }
  if(url.pathname.startsWith('/api/'))return send(res,404,{error:'No encontrado'});
  if(url.pathname!=='/'&&url.pathname!=='/index.html')return send(res,404,{error:'No encontrado'});
  const file=resolve(root,'index.html');
  const content=await readFile(file);return send(res,200,content.toString('utf8'),mime[extname(file)]||'application/octet-stream');
 }catch(e){if(e.message==='large')return send(res,413,{error:'Solicitud demasiado grande'});if(e instanceof SyntaxError)return send(res,400,{error:'Formato inválido'});console.error('request failed:',e.message);return send(res,500,{error:'Error interno'})}
});
const port=Number(process.env.PORT)||3000;server.listen(port,'0.0.0.0',()=>console.log('Excalibur escuchando en el puerto '+port));
