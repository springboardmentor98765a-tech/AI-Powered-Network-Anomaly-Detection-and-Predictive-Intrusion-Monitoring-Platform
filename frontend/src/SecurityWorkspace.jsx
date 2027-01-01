import { readApiResponse } from "./apiResponse";
import { DisplaySettings } from "./ResponseCenter";
import React,{useState,useEffect,useCallback} from 'react';
import ManagedAlerts from './ManagedAlerts';
import IncidentManagement from './IncidentManagement';
import './IncidentManagement.css';
const API=import.meta.env.VITE_API_URL || 'http://localhost:8000';
async function request(path,method='GET',body){
 const r=await fetch(API+path,{method,credentials:'include',headers:{'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});
 const data=await readApiResponse(r); if(!r.ok) throw new Error(typeof data.detail==='string'?data.detail:JSON.stringify(data.detail||data)); return data;
}
export default function SecurityWorkspace({user}){
 const [tab,setTab]=useState(user.role==='ENTERPRISE'?'Notifications':'Alert queue'),[data,setData]=useState(null),[prefs,setPrefs]=useState(null),[error,setError]=useState(''),[message,setMessage]=useState(''),[busy,setBusy]=useState(false),[page,setPage]=useState(1),[unread,setUnread]=useState(false);
 const refresh=useCallback(async()=>{try{setData(await request(`/notifications?page=${page}&page_size=20&unread_only=${unread}`));setError('')}catch(e){setError(e.message)}},[page,unread]);
 useEffect(()=>{refresh();const t=setInterval(refresh,10000);return()=>clearInterval(t)},[refresh]);
 useEffect(()=>{if(tab==='Notification settings'){setPrefs(null);request('/notifications/preferences').then(setPrefs).catch(e=>setError(e.message))}},[tab]);
 async function action(path,method,body){setBusy(true);setMessage('');try{const result=await request(path,method,body);if(method==='PUT')setPrefs(result);setMessage('Saved successfully.');await refresh()}catch(e){setError(e.message)}finally{setBusy(false)}}
 return <div className="im-page"><div className="im-header"><div><h1>Alert &amp; Incident Management</h1><p>Security operations · Module 5 · Historical / experimental detection</p></div><span className="im-badge">Notifications refresh every 10 seconds</span></div>
 <div className="im-actions">{(user.role==='ENTERPRISE'?['Notifications','Notification settings']:['Alert queue','Incident management','Notifications','Notification settings']).map(t=><button key={t} className={tab===t?'im-primary':''} onClick={()=>{setTab(t);setMessage('')}}>{t}{t==='Notifications'?` (${data?.unread_count ?? '—'})`:''}</button>)}</div>
 {error&&<div className="im-error">{error}</div>}{message&&<div className="im-success">{message}</div>}
 {tab==='Alert queue'&&<ManagedAlerts user={user}/>}{tab==='Incident management'&&<IncidentManagement user={user}/>}
 {tab==='Notifications'&&<div className="im-panel"><div className="im-header"><h2>Security notifications</h2><div className="im-actions"><label><input type="checkbox" checked={unread} onChange={e=>{setUnread(e.target.checked);setPage(1)}}/> Unread only</label><button onClick={refresh}>Refresh</button><button disabled={busy} onClick={()=>action('/notifications/read-all','PATCH')}>Mark all as read</button></div></div>
 {!data?<p>Loading notifications…</p>:!data.records.length?<p>No notifications on this page.</p>:data.records.map(n=><div key={n.id} className="im-history-item" style={{borderLeftColor:n.read_at?'#64748b':'#22d3ee'}}><strong>{n.title}</strong> <span className={`im-badge ${n.priority==='P1'?'im-critical':n.priority==='P2'?'im-high':''}`}>{n.priority||'—'}</span> <span>{n.read_at?'Read':'Unread'}</span><p>{n.message}</p><small>{new Date(n.created_at).toLocaleString()} {n.alert_id?` · Alert #${n.alert_id}`:''} {n.incident_id?` · Incident #${n.incident_id}`:''}</small>{!n.read_at&&<button disabled={busy} onClick={()=>action(`/notifications/${n.id}/read`,'PATCH')}>Mark as read</button>}</div>)}
 <div className="im-pagination"><button disabled={page<=1} onClick={()=>setPage(p=>p-1)}>Previous</button><span>Page {page} / {Math.max(1,data?.total_pages||1)}</span><button disabled={page>=(data?.total_pages||1)} onClick={()=>setPage(p=>p+1)}>Next</button></div></div>}
 {tab==='Notification settings'&&<DisplaySettings user={user}/>}
 {tab==='Notification settings'&&<div className="im-panel"><h2>Notification preferences</h2>{prefs?<form className="im-form" onSubmit={e=>{e.preventDefault();action('/notifications/preferences','PUT',prefs)}}>{[['threat_alerts','Threat alerts'],['escalations','Priority escalations'],['incident_updates','Incident updates']].map(([k,label])=><label key={k}><input type="checkbox" checked={prefs[k]} onChange={e=>setPrefs({...prefs,[k]:e.target.checked})}/> {label}</label>)}<label>Minimum threat priority</label><select value={prefs.minimum_priority} onChange={e=>setPrefs({...prefs,minimum_priority:e.target.value})}>{['P1','P2','P3','P4'].map(p=><option key={p}>{p}</option>)}</select><button className="im-primary" disabled={busy}>Save preferences</button></form>:<p>Loading preferences…</p>}</div>}
 </div>
}
