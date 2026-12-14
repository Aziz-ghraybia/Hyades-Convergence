"""DeepLog variant 3: one sequence per process; the program name is a context token, the model predicts
only the actions (source:event code). Same time split as train_deeplog.py.
  python3 tools/models/deeplog_process_context.py dataset.ndjson [window]"""
import json, collections, sys, random
import numpy as np, torch, torch.nn as nn
random.seed(1); torch.manual_seed(1); torch.set_num_threads(2)
rows=[json.loads(l) for l in open(sys.argv[1])]
rows.sort(key=lambda r:(r['session'],r['t']))
per=lambda t:'train' if (t[11:16]<'09:45' or t[11:16]>='13:00') else 'val' if t[11:16]>='12:00' else 'test'
W=int(sys.argv[2]) if len(sys.argv)>2 else 6
sess=collections.defaultdict(list)
for i,r in enumerate(rows): sess[r['session']].append(i)
def action(k): s,c,_=k.split(':',2); return f"{s}:{c}"
def name(k): return 'proc:'+k.split(':',2)[2]
tr=[i for i,r in enumerate(rows) if per(r['t'])=='train' and not r['label']]
cn=collections.Counter(name(rows[i]['key']) for i in tr); ca=collections.Counter(action(rows[i]['key']) for i in tr)
vocab=['<pad>','<unk>']+sorted(k for k,c in cn.items() if c>=2)+sorted(k for k,c in ca.items() if c>=2)
ix={k:i for i,k in enumerate(vocab)}; UNK=1
def seq(idx):
    """history tokens: [pad..., name, a1, a2, ...]; targets a1..an"""
    nm=ix.get(name(rows[idx[0]]['key']),UNK)
    acts=[ix.get(action(rows[i]['key']),UNK) for i in idx]
    hist=[0]*(W-1)+[nm]+acts
    return [(hist[j:j+W],acts[j]) for j in range(len(acts))]
X=[];Y=[]
for s,idx in sess.items():
    idx=[i for i in idx if i in set(tr)] if False else [i for i in idx if per(rows[i]['t'])=='train' and not rows[i]['label']]
    if not idx: continue
    for h,y in seq(idx):
        if y!=UNK: X.append(h);Y.append(y)
X=torch.tensor(X);Y=torch.tensor(Y); print("train windows",len(X),"vocab",len(vocab))
class Net(nn.Module):
    def __init__(s,V):
        super().__init__(); s.e=nn.Embedding(V,32); s.l=nn.LSTM(32,64,2,batch_first=True); s.f=nn.Linear(64,V)
    def forward(s,x): o,_=s.l(s.e(x)); return s.f(o[:,-1])
net=Net(len(vocab)); opt=torch.optim.Adam(net.parameters(),2e-3); lf=nn.CrossEntropyLoss()
for ep in range(15):
    p=torch.randperm(len(X))
    for b in range(0,len(X),256):
        bb=p[b:b+256]; opt.zero_grad(); l=lf(net(X[bb]),Y[bb]); l.backward(); opt.step()
print("loss",l.item())
# score every session over its full life
rank={}
with torch.no_grad():
    for s,idx in sess.items():
        pairs=seq(idx); H=torch.tensor([h for h,_ in pairs]); lg=net(H); lg[:,0]=-1e9; lg[:,1]=-1e9
        for (h,y),i,row in zip(pairs,idx,lg):
            rank[i]=None if y==UNK else int((row>row[y]).sum())+1
def evalg(G):
    out={}
    for part in('val','test'):
        agg={}
        for s,idx in sess.items():
            ii=[i for i in idx if per(rows[i]['t'])==part]
            if not ii: continue
            agg[s]=(any(rows[i]['label'] for i in ii), any(rank[i] is None or rank[i]>G for i in ii), rows[ii[0]]['host'])
        out[part]=agg
    return out
for G in (1,2,3,4,5,8):
    o=evalg(G); v=o['val']; t=o['test']
    vf=sum(1 for l,f,_ in v.values() if not l and f)/max(1,sum(1 for l,f,_ in v.values() if not l))
    tp=sum(1 for l,f,_ in t.values() if l and f); fn=sum(1 for l,f,_ in t.values() if l and not f)
    fp=sum(1 for l,f,_ in t.values() if not l and f); tn=sum(1 for l,f,_ in t.values() if not l and not f)
    print(f"G={G} val seqFPR {vf:.4f} | test seq recall {tp}/{tp+fn} FP {fp}/{fp+tn} ({fp/(fp+tn):.4f})")
