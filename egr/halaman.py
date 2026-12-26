"""Halaman analis (Human-in-the-Loop). Semua data dipasang lewat textContent agar aman dari XSS."""
HALAMAN = """<!doctype html><html lang="id"><head><meta charset="utf-8"><title>Meja Analis EGR-IDS</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1c2330}
header{background:#14213d;color:#fff;padding:14px 24px;display:flex;justify-content:space-between}
main{max-width:1200px;margin:20px auto;padding:0 20px}h2{font-size:17px;margin:24px 0 8px}
table{width:100%;border-collapse:collapse;background:#fff}th,td{text-align:left;padding:8px 10px;
border-bottom:1px solid #e3e6eb;vertical-align:top}th{font-size:13px;color:#5a6474}
.l{font-weight:600;padding:2px 8px;border-radius:4px;white-space:nowrap}.l1{background:#fff3cd}
.l2{background:#ffd9b0}.l3{background:#f8c4c4}button{font:inherit;font-size:13px;margin:2px;
padding:4px 9px;border:1px solid #aab2bf;border-radius:4px;background:#fff;cursor:pointer}
small{color:#5a6474}.kosong{padding:14px;background:#fff;color:#5a6474}</style></head><body>
<header><b>Meja Analis EGR-IDS</b><span id="mode"></span></header><main>
<h2>Tindakan yang sedang aktif</h2><div id="aktif"></div>
<h2>Alert untuk ditinjau</h2><div id="alert"></div>
<p><small id="putih"></small></p></main><script>
const NAMA={1:"L1 Alert analis",2:"L2 Batasi laju",3:"L3 Blokir"};
function el(t,s,c){const e=document.createElement(t);if(s!=null)e.textContent=s;if(c)e.className=c;return e}
function tabel(judul,baris){if(!baris.length)return el("div","Belum ada.","kosong");
const t=el("table"),h=el("tr");judul.forEach(j=>h.append(el("th",j)));t.append(h);
baris.forEach(b=>{const r=el("tr");b.forEach(x=>{const d=el("td");d.append(x??"-");r.append(d)});t.append(r)});return t}
function tombol(id,p,teks){const b=el("button",teks);b.onclick=async()=>{b.disabled=true;
const r=await fetch(`/putuskan/${encodeURIComponent(id)}/${p}`,{method:"POST",headers:{"x-egr":"1"}});
if(!r.ok)alert("Gagal: "+r.status);muat()};return b}
async function muat(){const r=await fetch("/status");if(!r.ok)return;const s=await r.json();
document.getElementById("mode").textContent="Mode "+s.mode;
document.getElementById("putih").textContent="Whitelist: "+s.whitelist.join(", ");
document.getElementById("aktif").replaceChildren(tabel(["IP","Aksi","Oleh","Lepas otomatis dalam"],
s.aktif.map(a=>[a.ip,a.aksi,a.oleh,a.sisa_detik+" detik"])));
document.getElementById("alert").replaceChildren(tabel(["Waktu","IP","Level","Dugaan","Bukti dan penjelasan","Keputusan analis"],
s.alert.map(a=>{const b=el("div");b.append(el("div",a.alasan));a.kontributor.forEach(k=>{const m=el("small",k);
m.style.display="block";b.append(m)});const k=el("div");if(a.keputusan)k.append(el("div","Dipilih: "+a.keputusan));
k.append(tombol(a.id,"setujui","Setujui blokir"),tombol(a.id,"batalkan","Batalkan blokir"),
tombol(a.id,"salah_deteksi","Salah deteksi"));return[new Date(a.waktu).toLocaleTimeString("id-ID"),a.ip,
el("span",NAMA[a.level],"l l"+a.level),(a.serangan||"")+(a.mitre?" ("+a.mitre+")":""),b,k]})))}
muat();setInterval(muat,2000)</script></body></html>"""
