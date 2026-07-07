// Package metrics — proxy trafik sayaçları ve canlı web izleme paneli.
//
// Tüm sayaçlar atomiktir (eşzamanlı bağlantılardan güvenle güncellenir). Tüm
// metotlar nil-güvenlidir; metrik kapalıyken (VK_METRICS verilmemiş) çağrılar
// sessizce yok sayılır.
package metrics

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"
)

type Metrics struct {
	Connections   atomic.Int64
	RowsSeen      atomic.Int64
	RowsMasked    atomic.Int64
	ValuesMasked  atomic.Int64
	FailOpen      atomic.Int64 // maskelenmeden geçen (fail-open) olay sayısı (G-02 gözlem)
	BytesToDB     atomic.Int64
	BytesToClient atomic.Int64
	started       time.Time
}

// OnFailOpen bir veri maskelenmeden geçtiğinde (fail-open) çağrılır. Operatörler
// bu sayacı izleyerek maskelemenin ne sıklıkta atlandığını görür.
func (m *Metrics) OnFailOpen() {
	if m == nil {
		return
	}
	m.FailOpen.Add(1)
}

func New() *Metrics {
	return &Metrics{started: time.Now()}
}

// OnRow bir sonuç satırı işlendiğinde çağrılır (maskedCount = maskelenen değer sayısı).
func (m *Metrics) OnRow(maskedCount int) {
	if m == nil {
		return
	}
	m.RowsSeen.Add(1)
	if maskedCount > 0 {
		m.RowsMasked.Add(1)
		m.ValuesMasked.Add(int64(maskedCount))
	}
}

// OnConnClose bir bağlantı kapandığında iletilen byte sayılarıyla çağrılır.
func (m *Metrics) OnConnClose(toDB, toClient int64) {
	if m == nil {
		return
	}
	m.Connections.Add(1)
	m.BytesToDB.Add(toDB)
	m.BytesToClient.Add(toClient)
}

type snapshot struct {
	Connections   int64 `json:"connections"`
	RowsSeen      int64 `json:"rows_seen"`
	RowsMasked    int64 `json:"rows_masked"`
	ValuesMasked  int64 `json:"values_masked"`
	FailOpen      int64 `json:"fail_open"`
	BytesToDB     int64 `json:"bytes_to_db"`
	BytesToClient int64 `json:"bytes_to_client"`
	UptimeSec     int64 `json:"uptime_sec"`
}

func (m *Metrics) snap() snapshot {
	return snapshot{
		Connections:   m.Connections.Load(),
		RowsSeen:      m.RowsSeen.Load(),
		RowsMasked:    m.RowsMasked.Load(),
		ValuesMasked:  m.ValuesMasked.Load(),
		FailOpen:      m.FailOpen.Load(),
		BytesToDB:     m.BytesToDB.Load(),
		BytesToClient: m.BytesToClient.Load(),
		UptimeSec:     int64(time.Since(m.started).Seconds()),
	}
}

// Handler /metrics (JSON) ve / (canlı HTML panel) sunar.
// Handler /healthz, /metrics ve / (panel) sunar. token boş değilse /metrics ve /
// için Bearer token veya ?token=... zorunludur (G-11). /healthz her zaman açıktır.
func (m *Metrics) Handler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	})

	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if token != "" && !authorized(r, token) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "yetkisiz", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/metrics", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.snap())
	}))
	mux.HandleFunc("/", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	}))
	return mux
}

// authorized token'ı sabit-zamanlı karşılaştırır (timing sızıntısını önler).
func authorized(r *http.Request, token string) bool {
	provided := r.URL.Query().Get("token")
	if provided == "" {
		if h := r.Header.Get("Authorization"); len(h) > 7 && h[:7] == "Bearer " {
			provided = h[7:]
		}
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

const dashboardHTML = `<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VeriKalkanı — Canlı Panel</title>
<style>
 body{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem}
 h1{font-size:1.4rem;margin:0 0 .3rem} .sub{color:#94a3b8;margin-bottom:1.5rem;font-size:.9rem}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem}
 .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:1.2rem}
 .card .label{color:#94a3b8;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em}
 .card .val{font-size:2rem;font-weight:700;margin-top:.3rem}
 .mask{color:#34d399} .warn{color:#fbbf24} .foot{margin-top:1.5rem;color:#64748b;font-size:.8rem}
</style></head><body>
<h1>🛡️ VeriKalkanı — Canlı İzleme Paneli</h1>
<div class="sub">Proxy trafiği ve maskeleme metrikleri · 1 sn'de bir güncellenir</div>
<div class="grid" id="g"></div>
<div class="foot" id="f">yükleniyor…</div>
<script>
 const cards=[["connections","Bağlantı",""],["rows_seen","Görülen Satır",""],
  ["rows_masked","Maskelenen Satır","mask"],["values_masked","Maskelenen Değer","mask"],
  ["fail_open","Fail-open (maskelenmeyen)","warn"],
  ["bytes_to_client","İstemciye Byte",""],["bytes_to_db","DB'ye Byte",""]];
 const fmt=n=>Number(n).toLocaleString('tr-TR');
 async function tick(){
  try{
   const m=await (await fetch('/metrics')).json();
   document.getElementById('g').innerHTML=cards.map(c=>
    '<div class="card"><div class="label">'+c[1]+'</div><div class="val '+c[2]+'">'+fmt(m[c[0]])+'</div></div>').join('');
   document.getElementById('f').textContent='Çalışma süresi: '+m.uptime_sec+' sn';
  }catch(e){document.getElementById('f').textContent='bağlantı yok…'}
 }
 tick();setInterval(tick,1000);
</script></body></html>`
