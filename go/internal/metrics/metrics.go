// Package metrics — proxy trafik sayaçları, Prometheus çıktısı ve canlı web paneli.
//
// Tüm sayaçlar atomiktir. Tüm metotlar nil-güvenlidir (metrik kapalıyken çağrılar
// sessizce yok sayılır). Uç noktalar:
//
//	/metrics    -> Prometheus metin formatı (Grafana/Prometheus scrape hedefi)
//	/api/stats  -> JSON (canlı panel için)
//	/           -> canlı HTML panel
//	/healthz    -> sağlık kontrolü (auth'suz)
package metrics

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

var kindNames = []string{"tc_kimlik", "credit_card", "phone", "email", "iban", "embedded"}

type Metrics struct {
	Connections   atomic.Int64
	ActiveConns   atomic.Int64 // gauge: o an açık bağlantı sayısı
	RowsSeen      atomic.Int64
	RowsMasked    atomic.Int64
	ValuesMasked  atomic.Int64
	FailOpen      atomic.Int64
	Degraded      atomic.Int64 // M1: kolon bağlamı çözülemedi -> yalnız değer taraması
	BytesToDB     atomic.Int64
	BytesToClient atomic.Int64
	ProcessNanos  atomic.Int64 // toplam maskeleme işleme süresi (ns) — latency
	byKind        map[string]*atomic.Int64
	started       time.Time
}

func New() *Metrics {
	m := &Metrics{started: time.Now(), byKind: make(map[string]*atomic.Int64, len(kindNames))}
	for _, k := range kindNames {
		m.byKind[k] = new(atomic.Int64)
	}
	return m
}

func (m *Metrics) OnConnOpen() {
	if m == nil {
		return
	}
	m.ActiveConns.Add(1)
}

func (m *Metrics) OnConnClose(toDB, toClient int64) {
	if m == nil {
		return
	}
	m.Connections.Add(1)
	m.ActiveConns.Add(-1)
	m.BytesToDB.Add(toDB)
	m.BytesToClient.Add(toClient)
}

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

func (m *Metrics) OnFailOpen() {
	if m == nil {
		return
	}
	m.FailOpen.Add(1)
}

// OnDegraded (M1): bir satırın kolon bağlamı çözülemedi — kolon-adı kuralları
// atlandı, yalnız değer taraması (checksum'lı PII) uygulandı. Fail-open DEĞİLDİR:
// satır yine maskelenir, veri bütünlüğü korunur. Ayrı sayaç, çünkü ayrı olay.
func (m *Metrics) OnDegraded() {
	if m == nil {
		return
	}
	m.Degraded.Add(1)
}

// OnKind, hangi PII türünün maskelendiğini sayar (per-kind gözlem).
func (m *Metrics) OnKind(kind string) {
	if m == nil {
		return
	}
	if c, ok := m.byKind[kind]; ok {
		c.Add(1)
	}
}

// AddProcessNanos, maskeleme işleme süresini biriktirir (latency).
func (m *Metrics) AddProcessNanos(ns int64) {
	if m == nil {
		return
	}
	m.ProcessNanos.Add(ns)
}

type snapshot struct {
	Connections   int64   `json:"connections"`
	ActiveConns   int64   `json:"active_connections"`
	RowsSeen      int64   `json:"rows_seen"`
	RowsMasked    int64   `json:"rows_masked"`
	ValuesMasked  int64   `json:"values_masked"`
	FailOpen      int64   `json:"fail_open"`
	Degraded      int64   `json:"degraded"`
	BytesToDB     int64   `json:"bytes_to_db"`
	BytesToClient int64   `json:"bytes_to_client"`
	AvgMaskUs     float64 `json:"avg_mask_us"`
	UptimeSec     int64   `json:"uptime_sec"`
}

func (m *Metrics) snap() snapshot {
	rows := m.RowsSeen.Load()
	avgUs := 0.0
	if rows > 0 {
		avgUs = float64(m.ProcessNanos.Load()) / float64(rows) / 1000.0
	}
	return snapshot{
		Connections:   m.Connections.Load(),
		ActiveConns:   m.ActiveConns.Load(),
		RowsSeen:      rows,
		RowsMasked:    m.RowsMasked.Load(),
		ValuesMasked:  m.ValuesMasked.Load(),
		FailOpen:      m.FailOpen.Load(),
		Degraded:      m.Degraded.Load(),
		BytesToDB:     m.BytesToDB.Load(),
		BytesToClient: m.BytesToClient.Load(),
		AvgMaskUs:     avgUs,
		UptimeSec:     int64(time.Since(m.started).Seconds()),
	}
}

func (m *Metrics) writeProm(w http.ResponseWriter) {
	s := m.snap()
	p := func(name, typ, help string, val interface{}) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, typ, name, val)
	}
	p("verikalkani_connections_total", "counter", "Toplam baglanti", s.Connections)
	p("verikalkani_active_connections", "gauge", "Aktif baglanti", s.ActiveConns)
	p("verikalkani_rows_seen_total", "counter", "Gorulen satir", s.RowsSeen)
	p("verikalkani_rows_masked_total", "counter", "Maskelenen satir", s.RowsMasked)
	p("verikalkani_values_masked_total", "counter", "Maskelenen deger", s.ValuesMasked)
	p("verikalkani_fail_open_total", "counter", "Maskelenmeden gecen (fail-open)", s.FailOpen)
	p("verikalkani_degraded_rows_total", "counter",
		"Kolon baglami cozulemeyen satir (yalniz deger taramasi)", s.Degraded)
	p("verikalkani_bytes_to_client_total", "counter", "Istemciye byte", s.BytesToClient)
	p("verikalkani_bytes_to_db_total", "counter", "DB'ye byte", s.BytesToDB)
	fmt.Fprintf(w, "# HELP verikalkani_mask_seconds_total Toplam maskeleme isleme suresi\n"+
		"# TYPE verikalkani_mask_seconds_total counter\nverikalkani_mask_seconds_total %f\n",
		float64(m.ProcessNanos.Load())/1e9)
	fmt.Fprintf(w, "# HELP verikalkani_masked_by_kind_total Ture gore maskeleme sayisi\n"+
		"# TYPE verikalkani_masked_by_kind_total counter\n")
	for _, k := range kindNames {
		fmt.Fprintf(w, "verikalkani_masked_by_kind_total{kind=%q} %d\n", k, m.byKind[k].Load())
	}
}

// Handler uç noktaları döndürür. token boş değilse /metrics, /api/stats ve / için
// Bearer token veya ?token=... zorunludur (G-11). /healthz her zaman açıktır.
func (m *Metrics) Handler(token string, onReload func()) http.Handler {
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

	// E-HC: durum-DEĞİŞTİREN yönetim uçları (/reload) için token ZORUNLU — token
	// boş olsa bile reddedilir. Okuma uçları token boşken açık olabilir (yalnız
	// gözlem), ama config/sertifika yeniden yükleten bir eylem kimlik-doğrulamasız
	// olmamalı: aksi halde herhangi biri (CSRF dahil, basit POST) tetikleyebilir.
	authAdmin := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if token == "" || !authorized(r, token) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "yönetim ucu: token zorunlu", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/metrics", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.writeProm(w)
	}))
	mux.HandleFunc("/api/stats", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.snap())
	}))
	// Yönetim API'si: config hot-reload (SIGHUP'a alternatif, cross-platform).
	if onReload != nil {
		mux.HandleFunc("/reload", authAdmin(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "POST kullanın", http.StatusMethodNotAllowed)
				return
			}
			onReload()
			_, _ = w.Write([]byte("config yeniden yüklendi\n"))
		}))
	}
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
 .mask{color:#34d399} .warn{color:#fbbf24} .act{color:#60a5fa}
 .foot{margin-top:1.5rem;color:#64748b;font-size:.8rem}
</style></head><body>
<h1>🛡️ VeriKalkanı — Canlı İzleme Paneli</h1>
<div class="sub">Proxy trafiği ve maskeleme metrikleri · 1 sn'de bir güncellenir · Prometheus: <code>/metrics</code></div>
<div class="grid" id="g"></div>
<div class="foot" id="f">yükleniyor…</div>
<script>
 const cards=[["active_connections","Aktif Bağlantı","act"],["connections","Toplam Bağlantı",""],
  ["rows_seen","Görülen Satır",""],["rows_masked","Maskelenen Satır","mask"],
  ["values_masked","Maskelenen Değer","mask"],["fail_open","Fail-open","warn"],
  ["avg_mask_us","Ort. Maske (µs)","act"],["bytes_to_client","İstemciye Byte",""]];
 const fmt=n=>Number(n).toLocaleString('tr-TR',{maximumFractionDigits:1});
 async function tick(){
  try{
   const m=await (await fetch('/api/stats')).json();
   document.getElementById('g').innerHTML=cards.map(c=>
    '<div class="card"><div class="label">'+c[1]+'</div><div class="val '+c[2]+'">'+fmt(m[c[0]])+'</div></div>').join('');
   document.getElementById('f').textContent='Çalışma süresi: '+m.uptime_sec+' sn';
  }catch(e){document.getElementById('f').textContent='bağlantı yok…'}
 }
 tick();setInterval(tick,1000);
</script></body></html>`
