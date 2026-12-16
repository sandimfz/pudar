// Package web serves the HTML pages and HTTP handlers (plain
// server-rendered HTML, no frontend framework).
package web

import (
	"errors"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"pudar/internal/auth"
	"pudar/internal/store"
)

const maxPhoto = 5 << 20 // 5 MB
const maxForm = maxPhoto + (1 << 20)

// Server holds the dependencies of the HTTP handlers.
type Server struct {
	auth  *auth.Authenticator
	store *store.Store
}

func New(a *auth.Authenticator, s *store.Store) *Server {
	return &Server{auth: a, store: s}
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.auth.Login)
	mux.HandleFunc("POST /logout", s.auth.Logout)
	mux.HandleFunc("GET /{$}", s.dashboard)
	mux.HandleFunc("POST /memories", s.create)
	mux.HandleFunc("GET /memories/{id}", s.detail)
	mux.HandleFunc("GET /memories/{id}/content", s.content)
	mux.HandleFunc("POST /memories/{id}/let-go", s.letGo)
	return mux
}

const pageCSS = `
body { font-family: system-ui, -apple-system, sans-serif; background: #f7f3ed; color: #292524; margin: 0; }
main { max-width: 860px; margin: 0 auto; padding: 24px 16px 64px; }
h1 { font-size: 28px; margin: 8px 0 4px; }
.tagline { color: #78716c; margin: 0 0 20px; }
.card { background: #fff; border: 1px solid #e7e5e4; border-radius: 14px; padding: 18px; margin: 14px 0; box-shadow: 0 1px 3px rgba(0,0,0,.05); }
.card h2 { margin: 0 0 6px; font-size: 18px; }
.card h2 a { color: #292524; text-decoration: none; }
.meta { color: #78716c; font-size: 14px; margin: 4px 0; }
.bar { height: 8px; background: #e7e5e4; border-radius: 99px; overflow: hidden; margin: 10px 0; }
.bar > div { height: 100%; background: #b45309; }
.bar.soon > div { background: #b91c1c; }
.badge { display: inline-block; background: #fef3c7; color: #92400e; border-radius: 99px; padding: 2px 10px; font-size: 12px; margin-left: 8px; }
.tombstone { border-style: dashed; color: #78716c; background: transparent; box-shadow: none; }
.tombstone code { font-size: 12px; word-break: break-all; }
button { background: #292524; color: #fff; border: 0; border-radius: 10px; padding: 9px 16px; cursor: pointer; font-size: 14px; }
button.ghost { background: transparent; color: #78716c; border: 1px solid #d6d3d1; }
input, select, textarea { width: 100%; box-sizing: border-box; border: 1px solid #d6d3d1; border-radius: 10px; padding: 10px; font: inherit; margin: 6px 0 12px; background: #fff; }
label { font-size: 14px; font-weight: 600; }
pre { white-space: pre-wrap; font: inherit; background: #fafaf9; border: 1px solid #e7e5e4; border-radius: 12px; padding: 16px; }
img.photo { max-width: 100%; border-radius: 12px; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
a { color: #b45309; }
`

var funcs = template.FuncMap{"formatTime": formatTime}

// jakarta is the display timezone (WIB), with a fixed UTC+7 fallback.
var jakarta = func() *time.Location {
	loc, err := time.LoadLocation("Asia/Jakarta")
	if err != nil {
		return time.FixedZone("WIB", 7*60*60)
	}
	return loc
}()

func formatTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.In(jakarta).Format("02 Jan 2006, 15:04 MST")
}

var loginTmpl = template.Must(template.New("login").Funcs(funcs).Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pudar — Masuk</title>
<style>{{.CSS}}</style>
<main>
<h1>Pudar</h1>
<p class="tagline">Kenangan yang kamu peluk, dan yang kamu biarkan pergi.</p>
<div class="card">
<form method="post" action="/login">
<label>Password <input name="password" type="password" placeholder="Password kamu" required autofocus></label>
<button>Masuk</button>
</form>
</div>
</main>`))

var dashTmpl = template.Must(template.New("dash").Funcs(funcs).Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pudar</title>
<style>{{.CSS}}</style>
<main>
<div class="row" style="justify-content:space-between">
<div><h1>Pudar</h1><p class="tagline">Kenangan yang kamu peluk, dan yang kamu biarkan pergi.</p></div>
<form method="post" action="/logout"><button class="ghost">Keluar</button></form>
</div>

<div class="card">
<h2>Simpan kenangan baru</h2>
<form method="post" action="/memories" enctype="multipart/form-data">
<label>Judul <input name="title" placeholder="Judul kenangan" required></label>
<label>Umur kenangan
<select name="lifetime">
<option value="30">30 hari</option>
<option value="90">90 hari</option>
<option value="365" selected>1 tahun</option>
<option value="1825">5 tahun</option>
</select></label>
<label>Catatan <textarea name="content" rows="4" placeholder="Tulis kenanganmu… (kosongkan kalau mau unggah foto)"></textarea></label>
<label>atau Foto <input name="photo" type="file" accept="image/jpeg,image/png"></label>
<button>Simpan kenangan</button>
</form>
</div>

<h2>Kenangan aktif</h2>
{{range .Active}}
<div class="card">
<h2><a href="/memories/{{.ID}}">{{.Title}}</a>{{if .DueSoon}}<span class="badge">segera pudar</span>{{end}}</h2>
<p class="meta">{{if eq .Kind "photo"}}Foto{{else}}Catatan{{end}} · dibuat {{formatTime .CreatedAt}} · terakhir dibuka {{formatTime .LastOpenedAt}}</p>
<div class="bar{{if .DueSoon}} soon{{end}}"><div style="width:{{.Percent}}%"></div></div>
<p class="meta">Pudar dalam {{.DaysLeft}} hari · {{formatTime .ExpiresAt}}</p>
<div class="row">
<a href="/memories/{{.ID}}"><button>Kenang (perpanjang umur)</button></a>
<form method="post" action="/memories/{{.ID}}/let-go" onsubmit="return confirm('Biarkan kenangan ini pergi sekarang? Ini tidak bisa dibatalkan.')"><button class="ghost" type="submit">Biarkan pergi</button></form>
</div>
</div>
{{else}}<p class="meta">Belum ada kenangan. Simpan yang pertama.</p>{{end}}

{{if .Purged}}
<h2>Sudah dilepaskan</h2>
{{range .Purged}}
<div class="card tombstone">
<h2>{{.Title}}</h2>
<p class="meta">Dilepaskan pada {{formatTime .PurgedAt}} · <code>{{printf "%.16s" .TombstoneHash}}…</code></p>
<p class="meta">Isinya tidak bisa dipulihkan lagi.</p>
</div>
{{end}}
{{end}}
</main>`))

var detailTmpl = template.Must(template.New("detail").Funcs(funcs).Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pudar — {{.Memory.Title}}</title>
<style>{{.CSS}}</style>
<main>
<p><a href="/">← Semua kenangan</a></p>
{{if eq .Memory.Status "purged"}}
<div class="card tombstone">
<h1>{{.Memory.Title}}</h1>
<p class="meta">Kenangan ini sudah dilepaskan pada {{formatTime .Memory.PurgedAt}}.</p>
<p class="meta">Nisan kriptografis: <code>{{.Memory.TombstoneHash}}</code></p>
<p>Isinya tidak bisa dipulihkan lagi — oleh siapa pun, termasuk kamu.</p>
</div>
{{else}}
<h1>{{.Memory.Title}}</h1>
<p class="meta">Dibuat {{formatTime .Memory.CreatedAt}} · terakhir dibuka {{formatTime .Memory.LastOpenedAt}} · pudar pada {{formatTime .Memory.ExpiresAt}} ({{.DaysLeft}} hari lagi)</p>
<p class="meta">Membuka kenangan ini memperpanjang umurnya satu periode penuh.</p>
{{if eq .Memory.Kind "photo"}}<img class="photo" src="/memories/{{.Memory.ID}}/content" alt="Foto kenangan">
{{else}}<pre>{{.Content}}</pre>{{end}}
<form method="post" action="/memories/{{.Memory.ID}}/let-go" onsubmit="return confirm('Biarkan kenangan ini pergi sekarang? Ini tidak bisa dibatalkan.')"><button class="ghost">Biarkan pergi sekarang</button></form>
{{end}}
</main>`))

type memoryView struct {
	store.Memory
	DaysLeft int
	Percent  int
	DueSoon  bool
}

type dashData struct {
	CSS    template.CSS
	Active []memoryView
	Purged []store.Memory
}

func toView(m store.Memory, now time.Time) memoryView {
	v := memoryView{Memory: m}
	exp, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return v
	}
	remaining := exp.Sub(now)
	if remaining > 0 {
		v.DaysLeft = int(math.Ceil(remaining.Hours() / 24))
		total := time.Duration(m.LifetimeDays) * 24 * time.Hour
		if total > 0 {
			v.Percent = int(remaining * 100 / total)
			if v.Percent > 100 {
				v.Percent = 100
			}
		}
	}
	v.DueSoon = v.DaysLeft <= 7
	return v
}

func (s *Server) requireLogin(w http.ResponseWriter, r *http.Request) bool {
	if s.auth.LoggedIn(r) {
		return true
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return false
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.LoggedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := loginTmpl.Execute(w, map[string]any{"CSS": template.CSS(pageCSS)}); err != nil {
		log.Println(err)
	}
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	if !s.requireLogin(w, r) {
		return
	}
	now := time.Now()
	if err := s.store.PurgeExpired(now); err != nil {
		log.Println(err)
	}
	data := dashData{CSS: template.CSS(pageCSS)}
	for _, m := range s.store.List() {
		if m.Status == store.StatusPurged {
			data.Purged = append(data.Purged, m)
		} else {
			data.Active = append(data.Active, toView(m, now))
		}
	}
	sort.Slice(data.Active, func(i, j int) bool { return data.Active[i].ExpiresAt < data.Active[j].ExpiresAt })
	sort.Slice(data.Purged, func(i, j int) bool { return data.Purged[i].PurgedAt > data.Purged[j].PurgedAt })
	if err := dashTmpl.Execute(w, data); err != nil {
		log.Println(err)
	}
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	if !s.requireLogin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseMultipartForm(maxForm); err != nil {
		http.Error(w, "form invalid or file too large", http.StatusBadRequest)
		return
	}
	title := strings.TrimSpace(r.FormValue("title"))
	lifetime, err := strconv.Atoi(r.FormValue("lifetime"))
	if title == "" || err != nil || (lifetime != 30 && lifetime != 90 && lifetime != 365 && lifetime != 1825) {
		http.Error(w, "input invalid", http.StatusBadRequest)
		return
	}

	kind, mime := "note", ""
	var plaintext []byte
	file, _, fileErr := r.FormFile("photo")
	if fileErr == nil {
		defer file.Close()
		b, err := io.ReadAll(io.LimitReader(file, maxPhoto+1))
		if err != nil || len(b) > maxPhoto {
			http.Error(w, "photo too large (max 5 MB)", http.StatusBadRequest)
			return
		}
		mime = http.DetectContentType(b)
		if mime != "image/jpeg" && mime != "image/png" {
			http.Error(w, "photo must be JPG or PNG", http.StatusBadRequest)
			return
		}
		kind, plaintext = "photo", b
	} else if !errors.Is(fileErr, http.ErrMissingFile) {
		http.Error(w, "failed to read photo", http.StatusBadRequest)
		return
	} else {
		text := strings.TrimSpace(r.FormValue("content"))
		if text == "" {
			http.Error(w, "fill in a note or attach a photo", http.StatusBadRequest)
			return
		}
		plaintext = []byte(text)
	}

	if _, err := s.store.Create(title, kind, mime, plaintext, lifetime, time.Now()); err != nil {
		log.Println(err)
		http.Error(w, "failed to save memory", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	if !s.requireLogin(w, r) {
		return
	}
	m, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	data := struct {
		CSS      template.CSS
		Memory   store.Memory
		Content  string
		DaysLeft int
	}{CSS: template.CSS(pageCSS), Memory: m}

	if m.Status == store.StatusActive {
		plain, err := s.store.Decrypt(m)
		if err != nil {
			log.Println(err)
			http.Error(w, "failed to open memory", http.StatusInternalServerError)
			return
		}
		// Opening a memory renews it for a full period.
		now := time.Now()
		if err := s.store.Touch(m.ID, now); err != nil {
			log.Println(err)
		}
		refreshed, _ := s.store.Get(m.ID)
		data.Memory = refreshed
		data.DaysLeft = toView(refreshed, now).DaysLeft
		if refreshed.Kind == "note" {
			data.Content = string(plain)
		}
	}
	if err := detailTmpl.Execute(w, data); err != nil {
		log.Println(err)
	}
}

func (s *Server) content(w http.ResponseWriter, r *http.Request) {
	if !s.requireLogin(w, r) {
		return
	}
	m, ok := s.store.Get(r.PathValue("id"))
	if !ok || m.Status != store.StatusActive {
		http.NotFound(w, r)
		return
	}
	plain, err := s.store.Decrypt(m)
	if err != nil {
		log.Println(err)
		http.Error(w, "failed to open memory", http.StatusInternalServerError)
		return
	}
	if m.Mime != "" {
		w.Header().Set("Content-Type", m.Mime)
	}
	_, _ = w.Write(plain)
}

func (s *Server) letGo(w http.ResponseWriter, r *http.Request) {
	if !s.requireLogin(w, r) {
		return
	}
	if err := s.store.LetGo(r.PathValue("id"), time.Now()); err != nil {
		http.Error(w, "memory not found or already released", http.StatusNotFound)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
