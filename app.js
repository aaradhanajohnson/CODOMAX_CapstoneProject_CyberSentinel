(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const state = { events: [], sourceName: "Demo dataset", updated: null };
  const alias = {
    timestamp: ["timestamp","time","date","datetime","@timestamp"],
    source_ip: ["source_ip","src_ip","ip","ip_address","client_ip","remote_addr"],
    username: ["username","user","account","user_name"],
    event: ["event","event_type","action","type","activity"],
    status: ["status","result","outcome","auth_status"],
    message: ["message","description","details","raw"]
  };
  const rules = [
    {name:"Repeated failed authentication",severity:"High",test:e=>/fail|denied|invalid|unauthori[sz]ed/i.test(`${e.status} ${e.event} ${e.message}`)},
    {name:"Successful login after repeated failures",severity:"Critical",test:e=>/success|accepted|login/i.test(`${e.status} ${e.event}`) && e.message.toLowerCase().includes("after failures")},
    {name:"Privileged account activity",severity:"Medium",test:e=>/admin|root|administrator|sudo/i.test(`${e.username} ${e.event} ${e.message}`)},
    {name:"Potential scanning / probing activity",severity:"High",test:e=>/scan|probe|port sweep|multiple ports/i.test(`${e.event} ${e.message}`)},
    {name:"Suspicious executable or script reference",severity:"Medium",test:e=>/\.(ps1|bat|sh|exe)\b|powershell|cmd\.exe/i.test(e.message)}
  ];
  const severityRank = {Critical:4,High:3,Medium:2,Low:1,Info:0};
  function normalise(obj, index) {
    const out = {};
    for (const [field, keys] of Object.entries(alias)) {
      const key = keys.find(k => Object.prototype.hasOwnProperty.call(obj, k));
      out[field] = key ? String(obj[key] ?? "") : "";
    }
    out.timestamp = out.timestamp || new Date().toISOString();
    out.source_ip = out.source_ip || "Unknown";
    out.username = out.username || "Unknown";
    out.event = out.event || "Log event";
    out.status = out.status || "";
    out.message = out.message || "";
    out.id = `evt-${index}-${Math.random().toString(36).slice(2,7)}`;
    const match = rules.find(rule => rule.test(out));
    out.detection = match ? match.name : "No rule matched";
    out.severity = match ? match.severity : "Info";
    out.incidentStatus = "Open";
    return out;
  }
  function detectBruteForce(events) {
    const counts = new Map();
    events.forEach(e => {
      if (/fail|denied|invalid/i.test(`${e.status} ${e.event} ${e.message}`) && e.source_ip !== "Unknown") {
        counts.set(e.source_ip, (counts.get(e.source_ip)||0)+1);
      }
    });
    events.forEach(e => {
      if ((counts.get(e.source_ip)||0) >= 3 && e.severity === "Info") {
        e.severity = "High";
        e.detection = "Repeated authentication failures from one IP";
      }
    });
  }
  function analyse(rows) {
    const events = rows.map(normalise);
    detectBruteForce(events);
    state.events = events;
    state.updated = new Date();
    render();
  }
  function demoData() {
    const now = Date.now();
    const ago = m => new Date(now - m*60000).toISOString();
    return [
      {timestamp:ago(4),source_ip:"198.51.100.23",username:"j.smith",event:"Authentication",status:"Failed",message:"Invalid password for user j.smith"},
      {timestamp:ago(5),source_ip:"198.51.100.23",username:"j.smith",event:"Authentication",status:"Failed",message:"Invalid password for user j.smith"},
      {timestamp:ago(6),source_ip:"198.51.100.23",username:"j.smith",event:"Authentication",status:"Failed",message:"Invalid password for user j.smith"},
      {timestamp:ago(8),source_ip:"203.0.113.42",username:"admin",event:"Login",status:"Success",message:"Privileged account login recorded"},
      {timestamp:ago(12),source_ip:"192.0.2.88",username:"svc-backup",event:"Process",status:"Observed",message:"powershell.exe launched by scheduled task"},
      {timestamp:ago(17),source_ip:"203.0.113.77",username:"guest",event:"Network",status:"Observed",message:"Port sweep pattern flagged by sample telemetry"},
      {timestamp:ago(24),source_ip:"192.0.2.14",username:"m.lee",event:"Authentication",status:"Success",message:"Normal interactive login"},
      {timestamp:ago(31),source_ip:"198.51.100.23",username:"j.smith",event:"Authentication",status:"Failed",message:"Invalid password for user j.smith"},
      {timestamp:ago(42),source_ip:"203.0.113.42",username:"root",event:"Privilege",status:"Observed",message:"sudo command execution recorded"},
      {timestamp:ago(51),source_ip:"192.0.2.14",username:"m.lee",event:"File access",status:"Success",message:"Read access to shared report"}
    ];
  }
  function safeDate(value) {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
  }
  function esc(value) {
    return String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function render() {
    const ev = state.events, threats = ev.filter(e=>e.severity!=="Info");
    const counts = {Critical:0,High:0,Medium:0,Low:0};
    threats.forEach(e=>counts[e.severity]++);
    $("totalEvents").textContent=ev.length;
    $("threatCount").textContent=threats.length;
    $("highCount").textContent=counts.Critical+counts.High;
    $("uniqueIps").textContent=new Set(ev.map(e=>e.source_ip).filter(ip=>ip!=="Unknown")).size;
    $("donutTotal").textContent=threats.length;
    $("criticalLegend").textContent=counts.Critical;$("highLegend").textContent=counts.High;
    $("mediumLegend").textContent=counts.Medium;$("lowLegend").textContent=counts.Low;
    const total=threats.length||1, deg=[counts.Critical,counts.High,counts.Medium,counts.Low].map(n=>n/total*360);
    const a=deg[0],b=a+deg[1],c=b+deg[2],d=c+deg[3];
    $("severityDonut").style.background=threats.length?`conic-gradient(#ff647c 0deg ${a}deg,#ffae59 ${a}deg ${b}deg,#5aa9ff ${b}deg ${c}deg,#50d3a0 ${c}deg ${d}deg,#31445c ${d}deg 360deg)`:"conic-gradient(#31445c 0deg 360deg)";
    $("lastUpdated").textContent=state.updated?`Updated ${state.updated.toLocaleTimeString()}`:"Waiting for data";
    $("fileStatus").textContent=state.sourceName;
    renderEvents();renderIncidents();
  }
  function filteredEvents() {
    const q=$("searchEvents").value.toLowerCase(), sev=$("severityFilter").value;
    return state.events.filter(e=>(sev==="all"||e.severity===sev) && `${e.source_ip} ${e.username} ${e.event} ${e.detection} ${e.message}`.toLowerCase().includes(q))
      .sort((a,b)=>(severityRank[b.severity]-severityRank[a.severity])||new Date(b.timestamp)-new Date(a.timestamp));
  }
  function renderEvents() {
    const rows=filteredEvents();
    $("showingCount").textContent=`Showing ${rows.length} of ${state.events.length} events`;
    $("eventRows").innerHTML=rows.length?rows.map(e=>`<tr><td>${esc(safeDate(e.timestamp))}</td><td><span class="event-name">${esc(e.event)}</span><span class="event-detail">${esc(e.detection)} · ${esc(e.message)}</span></td><td>${esc(e.source_ip)}</td><td>${esc(e.username)}</td><td><span class="severity sev-${e.severity.toLowerCase()}">${e.severity.toUpperCase()}</span></td><td><span class="state state-${e.incidentStatus.toLowerCase()}">${e.incidentStatus.toUpperCase()}</span></td></tr>`).join(""):`<tr><td colspan="6" class="empty">No matching events.</td></tr>`;
  }
  function renderIncidents() {
    const incidents=state.events.filter(e=>e.severity!=="Info");
    const open=incidents.filter(e=>e.incidentStatus==="Open");
    $("openIncidents").textContent=`${open.length} open`;
    $("incidentList").innerHTML=incidents.length?incidents.sort((a,b)=>severityRank[b.severity]-severityRank[a.severity]).slice(0,7).map(e=>`<div class="incident"><div><b>${esc(e.detection)}</b><small>${esc(e.source_ip)} · ${esc(e.username)} · ${e.severity}</small></div>${e.incidentStatus==="Open"?`<button class="resolve-btn" data-resolve="${esc(e.id)}">Resolve</button>`:`<span class="state state-resolved">RESOLVED</span>`}</div>`).join(""):`<div class="empty">No incidents to display.</div>`;
    document.querySelectorAll("[data-resolve]").forEach(btn=>btn.addEventListener("click",()=>{const item=state.events.find(e=>e.id===btn.dataset.resolve);if(item){item.incidentStatus="Resolved";render();toast("Incident marked as resolved.");}}));
  }
  function parseCSV(text) {
    const lines=text.replace(/^\uFEFF/,"").split(/\r?\n/).filter(l=>l.trim());
    if(lines.length<2) throw new Error("CSV needs a header row and at least one data row.");
    const parseLine=line=>{const out=[];let cur="",quoted=false;for(let i=0;i<line.length;i++){const ch=line[i];if(ch==='"'&&line[i+1]==='"'&&quoted){cur+='"';i++;}else if(ch==='"'){quoted=!quoted;}else if(ch===","&&!quoted){out.push(cur);cur="";}else cur+=ch;}out.push(cur);return out;};
    const headers=parseLine(lines[0]).map(h=>h.trim().toLowerCase());
    return lines.slice(1).map(line=>{const vals=parseLine(line);const obj={};headers.forEach((h,i)=>obj[h]=vals[i]??"");return obj;});
  }
  async function importFile(file) {
    if(!file)return;
    if(file.size>5*1024*1024){toast("File exceeds the 5 MB limit.");return;}
    try{
      const text=await file.text();let rows;
      if(file.name.toLowerCase().endsWith(".csv")) rows=parseCSV(text);
      else if(file.name.toLowerCase().endsWith(".jsonl")) rows=text.split(/\r?\n/).filter(Boolean).map(line=>JSON.parse(line));
      else if(file.name.toLowerCase().endsWith(".json")){const parsed=JSON.parse(text);rows=Array.isArray(parsed)?parsed:(parsed.events||parsed.logs||[]);}
      else {rows=text.split(/\r?\n/).filter(Boolean).map((line,i)=>({timestamp:new Date().toISOString(),event:"Raw log line",message:line,source_ip:(line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)||[])[0]||"Unknown",status:/fail|denied|invalid/i.test(line)?"Failed":"Observed"}));}
      if(!Array.isArray(rows)||!rows.length)throw new Error("No log records found. JSON should be an array or contain an events/logs array.");
      if(rows.some(r=>!r||typeof r!=="object"||Array.isArray(r)))throw new Error("Each log record must be a JSON object.");
      analyse(rows);state.sourceName=file.name;render();toast(`Analysed ${rows.length} log records.`);
    }catch(err){toast(`Import failed: ${err.message}`);}
  }
  function download(name,content,type) {
    const blob=new Blob([content],{type}),url=URL.createObjectURL(blob),a=document.createElement("a");
    a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);
  }
  function exportCSV() {
    const rows=filteredEvents(),headers=["timestamp","event","detection","source_ip","username","severity","status","message"];
    const quote=v=>`"${String(v??"").replace(/"/g,'""')}"`;
    download("cybersentinel-events.csv",[headers.join(","),...rows.map(e=>[e.timestamp,e.event,e.detection,e.source_ip,e.username,e.severity,e.incidentStatus,e.message].map(quote).join(","))].join("\n"),"text/csv");
    toast("Filtered event list exported.");
  }
  function report() {
    const ev=state.events,summary={project:"CyberSentinel",generated_at:new Date().toISOString(),source:state.sourceName,total_events:ev.length,unique_source_ips:new Set(ev.map(e=>e.source_ip)).size,severity_counts:Object.fromEntries(["Critical","High","Medium","Low","Info"].map(s=>[s,ev.filter(e=>e.severity===s).length])),open_incidents:ev.filter(e=>e.severity!=="Info"&&e.incidentStatus==="Open").length,resolved_incidents:ev.filter(e=>e.incidentStatus==="Resolved").length,detections:ev.map(({id,...rest})=>rest),methodology:"Deterministic local rules and repeated failed-authentication threshold (3+ events per source IP).",limitations:["Rule-based indicators can produce false positives and false negatives.","This tool does not perform network scanning, exploit testing, reputation lookups, or malware analysis.","IP addresses in sample data use documentation-only ranges.","Human validation is required before incident response actions."]};
    download("cybersentinel-security-report.json",JSON.stringify(summary,null,2),"application/json");toast("Security report downloaded.");
  }
  let toastTimer;
  function toast(message){const el=$("toast");el.textContent=message;el.classList.add("show");clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.remove("show"),2800);}
  $("loadDemo").addEventListener("click",()=>{state.sourceName="Built-in demo dataset";analyse(demoData());state.sourceName="Built-in demo dataset";render();toast("Demo security events loaded.");});
  $("logFile").addEventListener("change",e=>importFile(e.target.files[0]));
  $("clearData").addEventListener("click",()=>{state.events=[];state.sourceName="No file selected";state.updated=null;$("logFile").value="";render();toast("Session data cleared.");});
  $("searchEvents").addEventListener("input",renderEvents);$("severityFilter").addEventListener("change",renderEvents);
  $("exportCsv").addEventListener("click",exportCSV);$("downloadReport").addEventListener("click",report);
  $("dismissNotice").addEventListener("click",()=>document.querySelector(".notice").remove());
  $("footerYear").textContent=new Date().getFullYear();
  // Start with sample events so the first screen demonstrates a working dashboard.
  state.sourceName="Built-in demo dataset";analyse(demoData());state.sourceName="Built-in demo dataset";render();
})();