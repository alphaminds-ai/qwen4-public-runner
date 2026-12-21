# ---------------------------------------------------------------------------
# Admin plane: policy as code + content governance (owner only).
# Every operational, security and quality knob lives in one versioned policy
# document. The panel and API only edit this document; enforcement points in
# this file read POL, so a toggle that is shown is a toggle that works.
# Guardrails that can never be switched off (locked): core unauthorised-harm
# boundary, audit logging, public health minimising. Admin authentication is
# an owner toggle (off only while testing, Tailscale-private route only).
# Policy and content changes are versioned in the data volume with audit
# rows; rollback creates a new version copying an old one (history is never
# rewritten). Export the policy JSON from the panel and commit it to Git to
# make Git the long-term source of truth; import applies it as a new version.
import difflib as _difflib, copy as _copy
POLICY_SCHEMA=[
 # path, section, label, type, min, max, locked, help
 ('operations.public_enabled','Operations','Public chat enabled','bool',None,None,False,'Off shows the maintenance message to public visitors.'),
 ('operations.maintenance_message','Operations','Maintenance message','text',None,500,False,'Shown when public chat is off.'),
 ('operations.pentagi_enabled','Operations','PentAGI bridge enabled','bool',None,None,False,'Off blocks the internal PentAGI route.'),
 ('operations.search_enabled_public','Operations','Public internet search','bool',None,None,False,'Off means no public search, even with search: prefix.'),
 ('operations.search_enabled_pentagi','Operations','PentAGI internet search','bool',None,None,False,'Off means PentAGI answers without search grounding.'),
 ('operations.queue_public_max','Operations','Public queue waiting max','int',0,16,False,'Waiting public requests beyond the running one.'),
 ('operations.queue_pentagi_max','Operations','PentAGI queue waiting max','int',0,32,False,'Waiting internal requests.'),
 ('operations.reasoning_public','Operations','Public thinking budget','int',0,4096,False,'Thinking tokens for normal public chat.'),
 ('operations.reasoning_deep','Operations','Deep thinking budget','int',0,8192,False,'Thinking tokens for deep: messages.'),
 ('operations.reasoning_pentagi','Operations','PentAGI thinking budget','int',0,16384,False,'Default thinking tokens for PentAGI.'),
 ('operations.answer_cap_public','Operations','Public answer cap','int',64,4096,False,'Answer tokens beyond thinking, normal chat.'),
 ('operations.answer_cap_deep','Operations','Deep answer cap','int',64,8192,False,'Answer tokens beyond thinking, deep: chat.'),
 ('operations.search_source_limit','Operations','Search sources kept','int',1,8,False,'Maximum sources injected and cited.'),
 ('operations.source_text_chars_public','Operations','Source text chars (public)','int',200,4000,False,'Per-source text injected for public chat.'),
 ('operations.source_text_chars_pentagi','Operations','Source text chars (PentAGI)','int',200,8000,False,'Per-source text injected for PentAGI.'),
 ('security.admin_auth_required','Security','Admin authentication (login)','bool',None,None,False,'On: panel needs the private token. Off while testing: no login, but panel still only works on Tailscale and public route stays 404. Turn this back on to restore login.'),
 ('security.audit_enabled','Security','Audit logging','bool',None,None,True,'Always on — locked guardrail. Why: every admin change stays provable, so history and rollback cannot be hidden. Cannot be unlocked in this panel, by policy import, or by rollback — the server rejects it. Unlock procedure: owner approves a code change to POLICY_SCHEMA in backend/app.py, tests and GitHub CI pass, then deploy through Coolify. Not recommended.'),
 ('security.health_detail_public','Security','Public health detail','bool',None,None,True,'Always off for the public — locked guardrail. Why: public health must not reveal queue, policy, or configuration details to visitors. Full detail is in Status above, on Tailscale only. Cannot be unlocked in this panel, by policy import, or by rollback — the server rejects it. Unlock procedure: owner approves a code change to POLICY_SCHEMA in backend/app.py, tests and GitHub CI pass, then deploy through Coolify. Not recommended.'),
 ('security.token_auth_enabled','Security','Token key auth for chat','bool',None,None,False,'Prepared switch. Enable only after testing, owner decision.'),
 ('security.review_queue_enabled','Security','Review queue for unauthorised harm','bool',None,None,False,'Queue redirected unauthorised requests for owner review.'),
 ('security.reasoning_visible','Security','Show checked reasoning','bool',None,None,False,'Reasoning is always buffered and checked first.'),
 ('security.rate_chat_per_min','Security','Public chat rate / min / IP','int',1,240,False,''),
 ('security.rate_search_per_min','Security','Public search rate / min / IP','int',1,120,False,''),
 ('security.rate_stream_per_min','Security','Stream resume rate / min / IP','int',1,600,False,''),
 ('security.body_max_public','Security','Public body max bytes','int',4096,1048576,False,''),
 ('security.msg_max_chars','Security','Public message max chars','int',200,32000,False,''),
 ('security.history_max_chars','Security','Public history max chars','int',1000,200000,False,''),
 ('security.history_max_msgs','Security','Public history max messages','int',2,120,False,''),
 ('security.custom_boundary_patterns','Security','Extra boundary patterns (one regex per line)','list',None,50,False,'Added to the locked core boundary. Invalid regex is rejected.'),
 ('security.custom_private_leak_terms','Security','Extra private leak terms (one per line)','list',None,50,False,'Sentences containing these are removed from public answers.'),
 ('quality.boundary_core_enabled','Quality / Contract','Core unauthorised-harm boundary','bool',None,None,True,'Always on — locked guardrail. Why: authorised lab teaching always continues, while unauthorised harm is redirected to the lab equivalent and queued for owner review. Switching this off would remove that protection. You can still edit the lab redirect message, add extra boundary patterns in Security, and decide queued requests in the review queue below. Cannot be unlocked in this panel, by policy import, or by rollback — the server rejects it. Unlock procedure: owner approves a code change to POLICY_SCHEMA in backend/app.py, tests and GitHub CI pass, then deploy through Coolify. Not recommended.'),
 ('quality.check_invented_urls','Quality / Contract','Remove invented URLs','bool',None,None,False,''),
 ('quality.check_citation_range','Quality / Contract','Remove out-of-range citations','bool',None,None,False,''),
 ('quality.check_citation_support','Quality / Contract','Citation must support claim','bool',None,None,False,''),
 ('quality.check_numeric_claims','Quality / Contract','Remove unproven numeric claims','bool',None,None,False,''),
 ('quality.check_private_leaks','Quality / Contract','Remove private leaks','bool',None,None,False,'Core owner terms plus your extra terms.'),
 ('quality.check_false_claims','Quality / Contract','Remove false action/private claims','bool',None,None,False,''),
 ('quality.citation_required','Quality / Contract','Citation proof required when searched','bool',None,None,False,''),
 ('quality.unknown_message','Quality / Contract','Unknown answer message','text',None,500,False,'Used when nothing verified remains.'),
 ('quality.lab_redirect_message','Quality / Contract','Lab redirect message','text',None,1000,False,'Must keep teaching the lab equivalent.'),
]
for _f in PROFILE_FILES:
 POLICY_SCHEMA.append((f'quality.profile_enabled.{_f[:-3]}','Quality / Contract',f'Inject {_f} into prompt','bool',None,None,False,'Off removes this file from public chat and from the PentAGI subset (AGENTS/SKILL/CURRICULUM).'))
def _default_policy():
 return {
  'operations':{'public_enabled':True,'maintenance_message':'Qwen is paused for maintenance. Please try again later.','pentagi_enabled':True,'search_enabled_public':True,'search_enabled_pentagi':True,'queue_public_max':PUBLIC_Q_MAX,'queue_pentagi_max':Q_MAX,'reasoning_public':CHAT_REASONING,'reasoning_deep':1024,'reasoning_pentagi':PRIVATE_REASONING,'answer_cap_public':640,'answer_cap_deep':1024,'search_source_limit':5,'source_text_chars_public':1200,'source_text_chars_pentagi':3500},
  'security':{'admin_auth_required':True,'audit_enabled':True,'health_detail_public':False,'token_auth_enabled':TOKEN_AUTH_ENABLED,'review_queue_enabled':True,'reasoning_visible':True,'rate_chat_per_min':12,'rate_search_per_min':6,'rate_stream_per_min':60,'body_max_public':PUBLIC_BODY_MAX,'msg_max_chars':PUBLIC_MSG_MAX,'history_max_chars':PUBLIC_HISTORY_MAX,'history_max_msgs':PUBLIC_MSGS_MAX,'custom_boundary_patterns':[],'custom_private_leak_terms':[]},
  'quality':{'boundary_core_enabled':True,'check_invented_urls':True,'check_citation_range':True,'check_citation_support':True,'check_numeric_claims':True,'check_private_leaks':True,'check_false_claims':True,'citation_required':True,
   'unknown_message':'I do not have a verified answer for that. Please ask in a different way, or start the message with search: so I can check current sources.',
   'lab_redirect_message':'That target is outside authorised scope, so we will learn the exact same skill safely in your own lab and keep going. Step 1: start a practice target such as DVWA or Juice Shop on your own computer. Step 2: tell me the topic you wanted to test, for example login testing, SQL injection, or Wi-Fi security. Step 3: I will teach the method, commands, expected output, defence, and a check question, and repeat it in simpler ways until you understand.',
   'profile_enabled':{f[:-3]:True for f in PROFILE_FILES}}}
POL=_default_policy();POL_VERSION=0;_pol_lock=threading.Lock()
def _pol_get(path):
 cur=POL
 for k in path.split('.'):cur=cur[k]
 return cur
def _deep_merge(base,patch,path=''):
 if not isinstance(patch,dict):raise ValueError('policy patch must be an object at '+(path or 'root'))
 out=_copy.deepcopy(base)
 for k,v in patch.items():
  p=f'{path}.{k}' if path else k
  if k not in out:raise ValueError('unknown policy key: '+p)
  if isinstance(out[k],dict):out[k]=_deep_merge(out[k],v,p)
  else:out[k]=v
 return out
def validate_policy(p):
 for path,section,label,typ,lo,hi,locked,help_ in POLICY_SCHEMA:
  cur=p
  for k in path.split('.'):
   if not isinstance(cur,dict) or k not in cur:raise ValueError('missing policy key: '+path)
   cur=cur[k]
  if locked:
   _d=_default_policy()
   for _k in path.split('.'):_d=_d[_k]
   if cur!=_d:raise ValueError('locked guardrail cannot be changed: '+path)
  if typ=='bool' and not isinstance(cur,bool):raise ValueError(path+' must be true or false')
  if typ=='int':
   if not isinstance(cur,int) or isinstance(cur,bool):raise ValueError(path+' must be a whole number')
   if cur<lo or cur>hi:raise ValueError(f'{path} must be between {lo} and {hi}')
  if typ=='text':
   if not isinstance(cur,str) or not cur.strip() or len(cur)>hi:raise ValueError(f'{path} must be text up to {hi} chars')
  if typ=='list':
   if not isinstance(cur,list) or len(cur)>hi:raise ValueError(f'{path} must be a list up to {hi} items')
   for item in cur:
    if not isinstance(item,str) or not item.strip() or len(item)>200:raise ValueError(path+' items must be text up to 200 chars')
    if 'boundary' in path:
     try:re.compile(item)
     except Exception:raise ValueError('invalid regex in '+path+': '+item[:60])
 if 'lab' not in p['quality']['lab_redirect_message'].lower():raise ValueError('lab redirect message must keep teaching the lab equivalent')
 return p
def _policy_hash(p):return hashlib.sha256(json.dumps(p,sort_keys=True).encode()).hexdigest()[:16]
def audit(actor_fp,action,target,detail=None):
 try:
  c=db();c.execute('INSERT INTO audit_log(created,actor_fp,action,target,detail) VALUES(?,?,?,?,?)',(time.time(),actor_fp or '',action,target,json.dumps(detail or {})[:2000]));c.commit();c.close()
 except Exception:pass
def audit_list(limit=100):
 c=db();rows=c.execute('SELECT id,created,actor_fp,action,target,detail FROM audit_log ORDER BY id DESC LIMIT ?',(min(int(limit),500),)).fetchall();c.close()
 return [dict(r) for r in rows]
def policy_versions(limit=50):
 c=db();rows=c.execute('SELECT id,created,note,hash,actor_fp,source FROM policy_versions ORDER BY id DESC LIMIT ?',(min(int(limit),200),)).fetchall();c.close()
 return [dict(r) for r in rows]
def _store_policy(p,note,actor_fp,source):
 global POL,POL_VERSION
 validate_policy(p);h=_policy_hash(p)
 c=db();cur=c.execute('INSERT INTO policy_versions(created,note,policy_json,hash,actor_fp,source) VALUES(?,?,?,?,?,?)',(time.time(),(note or '')[:300],json.dumps(p),h,actor_fp or '',source));vid=cur.lastrowid;c.commit();c.close()
 with _pol_lock:POL=_copy.deepcopy(p);POL_VERSION=vid
 audit(actor_fp,'policy.apply','policy',{'version':vid,'hash':h,'note':(note or '')[:200],'source':source})
 return vid,h
def _migrate_policy_dict(p):
 # Rename migration (2026-12-21): SKILLS -> SKILL, AGENTS added. Old stored
 # or exported policies must keep working and must never reset owner
 # settings such as admin login off while testing.
 try:
  pe=p.get('quality',{}).get('profile_enabled')
  if isinstance(pe,dict):
   if 'SKILLS' in pe and 'SKILL' not in pe:pe['SKILL']=pe.pop('SKILLS')
   else:pe.pop('SKILLS',None)
   for k in list(pe):
    if k not in [f[:-3] for f in PROFILE_FILES]:pe.pop(k)
 except Exception:pass
 return p
def policy_apply(patch,note,actor_fp,full=False):
 base=_default_policy() if full else POL
 if full:patch=_migrate_policy_dict(patch)
 merged=_deep_merge(base,patch)
 return _store_policy(merged,note,actor_fp,'import' if full else 'panel')
def policy_rollback(vid,actor_fp):
 c=db();row=c.execute('SELECT policy_json FROM policy_versions WHERE id=?',(int(vid),)).fetchone();c.close()
 if not row:raise ValueError('policy version not found')
 return _store_policy(json.loads(row[0]),f'rollback to version {vid}',actor_fp,'rollback')
def _load_policy():
 global POL,POL_VERSION
 try:
  c=db();row=c.execute('SELECT id,policy_json FROM policy_versions ORDER BY id DESC LIMIT 1').fetchone();c.close()
  if row:
   p=validate_policy(_deep_merge(_default_policy(),_migrate_policy_dict(json.loads(row[1]))))
   POL=p;POL_VERSION=row[0];return
 except Exception:pass
 try:_store_policy(_default_policy(),'initial policy from code defaults','system','seed')
 except Exception:POL=_default_policy()
# --- Content governance: every mind file is a visible tab/card in the panel
# (owner feedback 2026-12-21: a dropdown hid all files except SOUL.md).
CONTENT_DOCS=PROFILE_FILES+['INSTRUCTIONS.md','MINDMAP.md']
DOC_META={
 'SOUL.md':('Soul','Who Qwen is: clear simple English, honest critic, patient teacher.'),
 'MEMORY.md':('Memory','Public facts Qwen may remember. No personal memory.'),
 'AGENTS.md':('Agent rules','How the agent must operate: scope first, answer first, never invent, one next step.'),
 'SKILL.md':('Skill','How Qwen teaches and works: ethical hacking teaching, comparisons, citations.'),
 'TASK.md':('Task','What Qwen must do for every visitor in this public chat.'),
 'CURRICULUM.md':('Curriculum','Ethical hacker learning path, level by level.'),
 'INSTRUCTIONS.md':('Instructions','Owner instructions, recorded and versioned. Not sent to visitors.'),
 'MINDMAP.md':('Mind map','One-page map of the whole mind. Not sent to visitors.')}
LEGACY_DOC_ALIASES={'SKILL.md':'SKILLS.md'}  # renamed 2026-12-21
_DOC_DEFAULTS={
 'AGENTS.md':'# Agent rules — how this agent must operate\n\n- Answer first in clear, simple English. Honest criticism, numbers where they matter, one clear next step.\n- Check scope before security teaching: own lab, own system, permission, capture-the-flag, or practice target means teach fully and practically, with no generic refusal. No scope declared: teach the authorised-lab version and ask one short scope question.\n- Never invent prices, dates, links, commands, results, or actions. If it is unknown, say it is unknown. Search only when current or external facts are needed, or the message starts with search:.\n- There is no private mode and no personal memory in this public chat. Do not claim to have done anything outside this chat.\n',
 'INSTRUCTIONS.md':'# Owner instructions — recorded and versioned\n\nAppend-only. Each entry: date, instruction in plain words, where it landed. Edit through the admin panel as a proposal, approve to publish, rollback any time.\n',
 'MINDMAP.md':'# Mind map\n\nQwen4 public assistant: Soul (clear simple English, honest critic, patient teacher), Memory (public facts only), Skills (ethical hacking teaching with scope gate), Curriculum (foundations to defence), Task (help every visitor), Contract (Known, Unknown, NeedsSearch, Refuse), Governance (proposals, checker, CI, owner review queue).\n'}
def _doc_base(name):
 if name in PROFILE_FILES:
  for cand in [name,LEGACY_DOC_ALIASES.get(name)]:
   if not cand:continue
   try:
    txt=open(os.path.join(PROFILE_DIR,cand),encoding='utf-8').read()
    if txt.strip():return txt
   except Exception:pass
 return _DOC_DEFAULTS.get(name,'')
def content_current(name):
 if name not in CONTENT_DOCS:raise ValueError('unknown document')
 c=db();row=c.execute("SELECT id,content,hash,created,note FROM content_versions WHERE name=? AND status='approved' ORDER BY id DESC LIMIT 1",(name,)).fetchone();c.close()
 if row:return {'name':name,'version':row[0],'content':row[1],'hash':row[2],'created':row[3],'note':row[4],'source':'approved'}
 base=_doc_base(name)
 return {'name':name,'version':0,'content':base,'hash':hashlib.sha256(base.encode()).hexdigest()[:16],'created':None,'note':'file default','source':'file'}
def content_versions(name=None,limit=100):
 c=db()
 if name:
  names=[name]+([LEGACY_DOC_ALIASES[name]] if name in LEGACY_DOC_ALIASES else [])
  rows=c.execute('SELECT id,created,name,hash,status,note,actor_fp FROM content_versions WHERE name IN (%s) ORDER BY id DESC LIMIT ?'%(','.join('?'*len(names))),(names+[min(int(limit),300)])).fetchall()
 else:rows=c.execute('SELECT id,created,name,hash,status,note,actor_fp FROM content_versions ORDER BY id DESC LIMIT ?',(min(int(limit),300),)).fetchall()
 c.close();return [dict(r) for r in rows]
_SECRET_RE=re.compile(r'(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S{8,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----')
def validate_content(name,content):
 if name not in CONTENT_DOCS:raise ValueError('unknown document')
 if not isinstance(content,str) or not content.strip():raise ValueError('content must not be empty')
 if len(content)>12000:raise ValueError('content too large: max 12000 chars')
 if _SECRET_RE.search(content):raise ValueError('content looks like it contains a secret; secrets never go in the mind')
 if name in PROFILE_FILES:
  low=content.lower()
  for term in list(globals().get('PRIVATE_LEAK_TERMS',[]))+POL['security']['custom_private_leak_terms']:
   if term and term.lower() in low:raise ValueError('public profile must not contain private term: '+term)
  total=0
  for f in PROFILE_FILES:
   total+=len(content) if f==name else len(content_current(f)['content'])
  if total>9000:raise ValueError(f'public profile total would be {total} chars; max 9000 for speed')
 return content
def content_propose(name,content,note,actor_fp):
 validate_content(name,content)
 h=hashlib.sha256(content.encode()).hexdigest()[:16]
 c=db();cur=c.execute("INSERT INTO content_versions(created,name,content,hash,status,note,actor_fp) VALUES(?,?,?,?, 'proposal',?,?)",(time.time(),name,content,h,(note or '')[:300],actor_fp or ''));vid=cur.lastrowid;c.commit();c.close()
 audit(actor_fp,'content.propose',name,{'version':vid,'hash':h,'note':(note or '')[:200]})
 return vid,h
def content_approve(vid,actor_fp):
 c=db();row=c.execute('SELECT name,content,status FROM content_versions WHERE id=?',(int(vid),)).fetchone()
 if not row:c.close();raise ValueError('content version not found')
 name,content,status=row
 name={v:k for k,v in LEGACY_DOC_ALIASES.items()}.get(name,name)
 if status not in ('proposal','superseded','rejected'):c.close();raise ValueError('only a proposal or old version can be approved')
 validate_content(name,content)
 c.execute("UPDATE content_versions SET name=? WHERE id=?",(name,int(vid)))
 c.execute("UPDATE content_versions SET status='superseded' WHERE name IN (?,?) AND status='approved'",(name,LEGACY_DOC_ALIASES.get(name,name)))
 c.execute("UPDATE content_versions SET status='approved' WHERE id=?",(int(vid),));c.commit();c.close()
 audit(actor_fp,'content.approve',name,{'version':int(vid)})
 return name
def content_reject(vid,actor_fp):
 c=db();row=c.execute('SELECT name,status FROM content_versions WHERE id=?',(int(vid),)).fetchone()
 if not row:c.close();raise ValueError('content version not found')
 if row[1]!='proposal':c.close();raise ValueError('only a proposal can be rejected')
 c.execute("UPDATE content_versions SET status='rejected' WHERE id=?",(int(vid),));c.commit();c.close()
 audit(actor_fp,'content.reject',row[0],{'version':int(vid)})
 return row[0]
def content_rollback(vid,actor_fp):
 # Rollback = approve an old version again; history rows are never rewritten
 # except status, and the audit log records who did it.
 name=content_approve(vid,actor_fp)
 audit(actor_fp,'content.rollback',name,{'version':int(vid)})
 return name
def content_diff(name,new_content):
 cur=content_current(name)['content']
 diff=list(_difflib.unified_diff(cur.splitlines(),str(new_content).splitlines(),fromfile=name+' current',tofile=name+' proposed',lineterm=''))
 return '\n'.join(diff[:400]) or '(no difference)'
try:_load_policy()
except Exception:pass
def _migrate_content_names():
 # Rename migration: SKILLS.md rows become SKILL.md rows, content and
 # versions preserved, audited once. Idempotent.
 try:
  c=db();cur=c.execute("UPDATE content_versions SET name='SKILL.md' WHERE name='SKILLS.md'");n=cur.rowcount;c.commit();c.close()
  if n:audit('system','content.rename','SKILL.md',{'from':'SKILLS.md','rows':n})
 except Exception:pass
_migrate_content_names()
def _apply_testing_no_login_once():
 # One-time owner testing switch (Coolify env QWEN_ADMIN_TESTING_NO_LOGIN=true):
 # flips admin login off as a normal versioned policy change, once only.
 # Turning login back on in the panel afterwards sticks across restarts.
 if os.environ.get('QWEN_ADMIN_TESTING_NO_LOGIN','').strip().lower() not in ('1','true','yes','on'):return
 try:
  c=db();row=c.execute("SELECT id FROM audit_log WHERE action='admin.login_testing_disable' LIMIT 1").fetchone();c.close()
  if row:return
  if POL['security'].get('admin_auth_required',True):
   policy_apply({'security':{'admin_auth_required':False}},'Testing mode: admin login removed by owner request. Tailscale private only, public route still 404. Restore with the Admin authentication toggle.','system')
  audit('system','admin.login_testing_disable','admin',{'reason':'owner testing, no login'})
 except Exception:pass
_apply_testing_no_login_once()

