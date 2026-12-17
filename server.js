import express from 'express';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const port = Number(process.env.PORT || 10000);
const secret = process.env.JWT_SECRET || 'development-only-change-me';
const pool = new pg.Pool({connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL ? {rejectUnauthorized: false} : undefined});
app.use(express.json({limit: '1mb'}));
app.use(express.static(__dirname));

async function query(text, params = []) { return pool.query(text, params); }
async function migrate() {
  await query(await fs.readFile(path.join(__dirname, 'schema.sql'), 'utf8'));
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) return;
  const found = await query('SELECT id FROM users WHERE role=$1 LIMIT 1', ['global_admin']);
  if (!found.rowCount) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await query('INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,$4)', ['Administrador general', process.env.ADMIN_EMAIL.toLowerCase(), hash, 'global_admin']);
  }
}
function token(user) { return jwt.sign({id: user.id, role: user.role, organizationId: user.organization_id}, secret, {expiresIn: '12h'}); }
function auth(req, res, next) {
  try { req.user = jwt.verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''), secret); next(); }
  catch { res.status(401).json({error: 'Sesión no válida o vencida.'}); }
}
function allow(...roles) { return (req,res,next) => roles.includes(req.user.role) ? next() : res.status(403).json({error: 'No tienes permiso para esta acción.'}); }
function orgScope(req, res, next) {
  const organizationId = req.user.role === 'global_admin'
    ? req.params.organizationId || req.body?.organizationId || req.query?.organizationId
    : req.user.organizationId;
  if (!organizationId) return res.status(400).json({error: 'Institución requerida.'});
  req.organizationId = organizationId; next();
}
async function assertStudent(org, id) {
  const record = await query('SELECT * FROM students WHERE organization_id=$1 AND id=$2 AND active=true', [org, id]);
  if (!record.rowCount) throw Object.assign(new Error('Expediente no encontrado en esta institución.'), {status: 404});
  return record.rows[0];
}
app.get('/health', (_,res) => res.json({ok:true}));
app.post('/api/auth/login', async (req,res,next) => { try {
  const user = (await query('SELECT * FROM users WHERE email=$1 AND active=true', [String(req.body.email || '').toLowerCase().trim()])).rows[0];
  if (!user || !(await bcrypt.compare(String(req.body.password || ''), user.password_hash))) return res.status(401).json({error:'Correo o contraseña incorrectos.'});
  res.json({token: token(user), user: {id:user.id,name:user.name,role:user.role,organizationId:user.organization_id}});
} catch (e) { next(e); }});
app.get('/api/me', auth, async (req,res,next) => { try {
  const row = (await query('SELECT id,name,email,role,organization_id FROM users WHERE id=$1 AND active=true',[req.user.id])).rows[0];
  if (!row) return res.status(401).json({error:'Cuenta desactivada.'}); res.json(row);
} catch(e){next(e);} });
app.get('/api/organizations', auth, allow('global_admin'), async (_,res,next) => { try { res.json((await query('SELECT o.*, count(s.id)::int AS student_count FROM organizations o LEFT JOIN students s ON s.organization_id=o.id AND s.active GROUP BY o.id ORDER BY o.name')).rows); } catch(e){next(e);} });
app.post('/api/organizations', auth, allow('global_admin'), async (req,res,next) => { try {
  const {name,cct} = req.body; if (!name || !cct) return res.status(400).json({error:'Nombre y CCT son obligatorios.'});
  res.status(201).json((await query('INSERT INTO organizations(name,cct) VALUES($1,$2) RETURNING *',[String(name).trim(),String(cct).trim().toUpperCase()])).rows[0]);
} catch(e){next(e);} });
app.get('/api/organizations/:organizationId/users', auth, orgScope, allow('global_admin','institution_admin'), async (req,res,next) => { try { res.json((await query('SELECT id,name,email,role,active,created_at FROM users WHERE organization_id=$1 ORDER BY name',[req.organizationId])).rows); } catch(e){next(e);} });
app.post('/api/organizations/:organizationId/users', auth, orgScope, allow('global_admin','institution_admin'), async (req,res,next) => { try {
  const {name,email,password,role='prefect'} = req.body; if (!name || !email || String(password).length < 10) return res.status(400).json({error:'Nombre, correo y contraseña temporal de 10 caracteres son obligatorios.'});
  if (!['institution_admin','prefect'].includes(role)) return res.status(400).json({error:'Rol no permitido.'});
  const hash = await bcrypt.hash(password,12);
  res.status(201).json((await query('INSERT INTO users(organization_id,name,email,password_hash,role) VALUES($1,$2,$3,$4,$5) RETURNING id,name,email,role,active',[req.organizationId,String(name).trim(),String(email).trim().toLowerCase(),hash,role])).rows[0]);
} catch(e){next(e);} });
app.patch('/api/organizations/:organizationId/users/:id', auth, orgScope, allow('global_admin','institution_admin'), async(req,res,next)=>{ try { const active=req.body.active===true; const result=await query('UPDATE users SET active=$1 WHERE id=$2 AND organization_id=$3 RETURNING id,name,email,role,active',[active,req.params.id,req.organizationId]); if(!result.rowCount)return res.status(404).json({error:'Cuenta no encontrada.'});res.json(result.rows[0]); }catch(e){next(e);} });
app.get('/api/students', auth, orgScope, async(req,res,next)=>{try { const search=String(req.query.q||'').trim(); const result=await query(`SELECT * FROM students WHERE organization_id=$1 AND active AND ($2='' OR full_name ILIKE '%'||$2||'%' OR group_name ILIKE '%'||$2||'%' OR qr_id=$2) ORDER BY group_name,full_name LIMIT 3000`,[req.organizationId,search]);res.json(result.rows);}catch(e){next(e);}});
app.post('/api/students', auth, orgScope, allow('global_admin','institution_admin'), async(req,res,next)=>{try {
  const s=req.body; if(!s.externalId||!s.qrId||!s.fullName||!s.groupName)return res.status(400).json({error:'Identificador, QR, nombre y grupo son obligatorios.'});
  const out=await query(`INSERT INTO students(organization_id,external_id,qr_id,full_name,group_name,birth_date,tutor,phone1,phone2,address,notes) VALUES($1,$2,$3,$4,$5,NULLIF($6,'')::date,$7,$8,$9,$10,$11) ON CONFLICT(organization_id,external_id) DO UPDATE SET qr_id=EXCLUDED.qr_id,full_name=EXCLUDED.full_name,group_name=EXCLUDED.group_name,birth_date=EXCLUDED.birth_date,tutor=EXCLUDED.tutor,phone1=EXCLUDED.phone1,phone2=EXCLUDED.phone2,address=EXCLUDED.address,notes=EXCLUDED.notes,updated_at=now() RETURNING *`,[req.organizationId,s.externalId,s.qrId,s.fullName,s.groupName,s.birthDate||'',s.tutor||'',s.phone1||'',s.phone2||'',s.address||'',s.notes||'']);res.status(201).json(out.rows[0]);
}catch(e){next(e);}});
app.post('/api/sync', auth, orgScope, async(req,res,next)=>{ const client=await pool.connect(); try {
  const operations=Array.isArray(req.body.operations)?req.body.operations:[]; if(operations.length>250)return res.status(400).json({error:'Máximo 250 operaciones por sincronización.'});
  const answers=[]; for(const operation of operations){ await client.query('BEGIN'); try { const prior=await client.query('SELECT result FROM sync_receipts WHERE organization_id=$1 AND client_operation_id=$2',[req.organizationId,operation.id]); if(prior.rowCount){answers.push(prior.rows[0].result);await client.query('COMMIT');continue;}
    let result; const p=operation.payload||{};
    if(operation.type==='movement.create'){await assertStudent(req.organizationId,p.studentId);const row=await client.query(`INSERT INTO movements(organization_id,student_id,idempotency_key,direction,related_date,created_at,author_id) VALUES($1,$2,$3,$4,COALESCE(NULLIF($5,'')::date,CURRENT_DATE),$6,$7) ON CONFLICT(organization_id,idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key RETURNING *`,[req.organizationId,p.studentId,operation.id,p.direction,p.relatedDate||'',p.createdAt||new Date().toISOString(),req.user.id]);result={id:operation.id,status:'applied',entity:row.rows[0]};}
    else if(operation.type==='incident.create'){await assertStudent(req.organizationId,p.studentId);const row=await client.query(`INSERT INTO incidents(organization_id,student_id,idempotency_key,categories,note,created_at,author_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(organization_id,idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key RETURNING *`,[req.organizationId,p.studentId,operation.id,JSON.stringify(p.categories||[]),String(p.note||'').slice(0,500),p.createdAt||new Date().toISOString(),req.user.id]);result={id:operation.id,status:'applied',entity:row.rows[0]};}
    else throw Object.assign(new Error('Operación no permitida.'),{status:400});
    await client.query('INSERT INTO sync_receipts(organization_id,client_operation_id,result) VALUES($1,$2,$3)',[req.organizationId,operation.id,result]);answers.push(result);await client.query('COMMIT');
  } catch(error){await client.query('ROLLBACK');throw error;} }
  res.json({results:answers});
}catch(e){next(e);}finally{client.release();}});
app.get('*', (_,res)=>res.sendFile(path.join(__dirname,'index.html')));
app.use((error,req,res,_next)=>{console.error(error);const code=error.status||(/unique|duplicate/i.test(error.message)?409:500);res.status(code).json({error:code===500?'No se pudo completar la operación.':error.message});});
migrate().then(()=>app.listen(port,'0.0.0.0',()=>console.log(`Prefectura Institucional en ${port}`))).catch(error=>{console.error(error);process.exit(1);});
