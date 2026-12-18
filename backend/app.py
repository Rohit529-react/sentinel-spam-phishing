from __future__ import annotations
import csv,os,re,sqlite3
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import urlparse
from fastapi import FastAPI,HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
ROOT=Path(__file__).resolve().parent.parent; DATA=Path(__file__).parent/'data'/'spam.csv'; DB=Path(__file__).parent/'data'/'scans.db'; URL_RE=re.compile(r'(?:https?://|www\.)[^\s<>\"\']+',re.I)
SAVE_SCAN_HISTORY = os.getenv("SAVE_SCAN_HISTORY", "true").lower() in {"1", "true", "yes", "on"}
app=FastAPI(title="Sentinel Inbox API",version="1.0.0"); app.add_middleware(CORSMiddleware,allow_origins=['http://localhost:5173','http://127.0.0.1:5173','http://localhost:8000','http://127.0.0.1:8000'],allow_methods=['*'],allow_headers=['*']); app.mount('/static',StaticFiles(directory=ROOT/'frontend'),name='static')
class ScanRequest(BaseModel): text:str=Field(min_length=3,max_length=12000)
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute('CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,text TEXT NOT NULL,verdict TEXT NOT NULL,risk INTEGER NOT NULL,created_at TEXT NOT NULL,signals TEXT NOT NULL)'); return c
def train():
 texts=[]; labels=[]
 with DATA.open(encoding='latin-1',newline='') as f:
  for row in csv.reader(f):
   if len(row)>=2 and row[0].strip().lower() in {'ham','spam'}: texts.append(row[1].strip()); labels.append(int(row[0].strip().lower()=='spam'))
 if len(texts)<100: raise RuntimeError('Training dataset missing or too small')
 v=TfidfVectorizer(ngram_range=(1,2),min_df=2,max_features=30000,strip_accents='unicode',sublinear_tf=True); x=v.fit_transform(texts); return v,MultinomialNB(alpha=.25).fit(x,labels),LogisticRegression(max_iter=500,class_weight='balanced').fit(x,labels),len(texts)
V,NB,LR,N=train()
def link_checks(text):
 urls=URL_RE.findall(text); flags=[]
 for raw in urls:
  u=raw.rstrip('.,!?;:)'); p=urlparse(u if u.startswith('http') else 'https://'+u); h=(p.hostname or '').lower()
  if not h: continue
  if '@' in p.netloc: flags.append('A link uses an @ sign to disguise its destination')
  if h.replace('.','').isdigit(): flags.append('A link points to a raw IP address')
  if h.startswith('xn--') or '.xn--' in h: flags.append('A link uses an internationalized lookalike domain')
  if h in {'bit.ly','tinyurl.com','t.co','cutt.ly','rb.gy','shorturl.at'}: flags.append('A shortened link hides its final destination')
  if h.split('.')[-1] in {'zip','mov','click','top','work','country'}: flags.append('A link uses a less common high-risk domain ending')
  if h.count('-')>=3 or len(h)>45: flags.append('A link has an unusual domain pattern')
 return urls,list(dict.fromkeys(flags))
@app.get('/')
def home(): return FileResponse(ROOT/'frontend'/'index.html')
@app.get('/api/health')
def health(): return {'status':'online','model':'TF-IDF + Naive Bayes / Logistic Regression','training_samples':N,'history_enabled':SAVE_SCAN_HISTORY}
@app.post('/api/scan')
def scan(req:ScanRequest):
 text=req.text.strip()
 if len(text)<3: raise HTTPException(422,'Enter at least 3 characters to scan')
 x=V.transform([text]); nb=float(NB.predict_proba(x)[0][1]); lr=float(LR.predict_proba(x)[0][1]); ml=(nb*.45+lr*.55)*100; urls,flags=link_checks(text); low=text.lower(); signals=list(flags); points=0
 rules=[(r'\b(verify|confirm|unlock|suspend|restricted|unusual activity)\b','Uses urgent account verification language',12),(r'\b(password|passcode|one.time.code|otp|login|credentials|bank details)\b','Requests sensitive login or payment information',16),(r'\b(prize|winner|claim|reward|free gift|lottery|cash prize)\b','Contains an unexpected prize or reward claim',13),(r'\b(act now|immediately|within 24 hours|expires today|urgent)\b','Pressures the reader to act quickly',9),(r'\b(gift card|wire transfer|crypto|bitcoin|payment now)\b','Mentions an unusual payment method',14)]
 for pattern,label,score in rules:
  if re.search(pattern,low): signals.append(label); points+=score
 risk=min(99,max(1,round(ml*.62+min(100,points+len(flags)*13)*.38)))
 if risk>=68 or (flags and risk>=52): verdict='Phishing risk'
 elif ml>=55: verdict='Spam'
 elif risk>=43: verdict='Suspicious'
 else: verdict='Likely safe'
 if flags and verdict=='Likely safe': verdict='Suspicious'; risk=max(risk,43)
 if not signals: signals.append('No common phishing language or suspicious link pattern detected')
 now=datetime.now(timezone.utc).isoformat(); scan_id=None
 if SAVE_SCAN_HISTORY:
  c=db(); cur=c.execute('INSERT INTO scans(text,verdict,risk,created_at,signals) VALUES(?,?,?,?,?)',(text,verdict,risk,now,'|'.join(signals))); scan_id=cur.lastrowid; c.commit(); c.close()
 return {'id':scan_id,'verdict':verdict,'risk':risk,'spam_probability':round(ml),'models':{'naive_bayes':round(nb*100),'logistic_regression':round(lr*100)},'urls':urls,'signals':signals,'created_at':now,'disclaimer':"Automated estimate only. Verify suspicious messages through the sender's official website or app."}
@app.get('/api/history')
def history(limit:int=50):
 if not SAVE_SCAN_HISTORY: return []
 c=db(); rows=c.execute('SELECT * FROM scans ORDER BY id DESC LIMIT ?',(min(max(limit,1),200),)).fetchall(); c.close(); return [{'id':r['id'],'text':r['text'],'verdict':r['verdict'],'risk':r['risk'],'created_at':r['created_at'],'signals':r['signals'].split('|')} for r in rows]
@app.get('/api/stats')
def stats():
 if not SAVE_SCAN_HISTORY: return {'scans':0,'flagged':0,'today':0,'training_samples':N}
 c=db(); total=c.execute('SELECT COUNT(*) FROM scans').fetchone()[0]; flagged=c.execute("SELECT COUNT(*) FROM scans WHERE verdict IN ('Phishing risk','Suspicious','Spam')").fetchone()[0]; today=c.execute("SELECT COUNT(*) FROM scans WHERE date(created_at)=date('now')").fetchone()[0]; c.close(); return {'scans':total,'flagged':flagged,'today':today,'training_samples':N}
@app.delete('/api/history')
def clear_history():
 if not SAVE_SCAN_HISTORY: return {'cleared':True}
 c=db(); c.execute('DELETE FROM scans'); c.commit(); c.close(); return {'cleared':True}