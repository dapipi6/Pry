package workbench

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type User struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	PasswordHex string `json:"password"`
	Salt        string `json:"salt"`
	Created     int64  `json:"created"`
}

type usersFile struct {
	Secret string `json:"secret"`
	Users  []User `json:"users"`
}

type UserStore struct {
	path string
	file usersFile
}

func hexFromBytes(b []byte) string { return hex.EncodeToString(b) }

func NewUserStore(path string) (*UserStore, error) {
	s := &UserStore{path: path}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &s.file); err != nil {
			return nil, err
		}
		if s.file.Secret == "" || s.file.Users == nil {
			s.file.Users = []User{}
		}
		return s, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	s.file = usersFile{Secret: hexFromBytes(buf), Users: []User{}}
	if err := s.save(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *UserStore) save() error {
	raw, err := json.MarshalIndent(s.file, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, raw, 0600)
}

func hashPassword(salt, password string) string {
	d := sha256.Sum256([]byte(salt + ":" + password))
	return hexFromBytes(d[:])
}

func (s *UserStore) Register(username, email, password string) (User, error) {
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	if username == "" || password == "" {
		return User{}, fmt.Errorf("username and password are required")
	}
	if err := validUsername(username); err != nil {
		return User{}, err
	}
	if err := validPassword(password); err != nil {
		return User{}, err
	}
	for _, u := range s.file.Users {
		if strings.EqualFold(u.Username, username) {
			return User{}, fmt.Errorf("operator %q already registered", username)
		}
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return User{}, err
	}
	salt := hexFromBytes(buf)
	u := User{
		Username:    username,
		Email:       email,
		PasswordHex: hashPassword(salt, password),
		Salt:        salt,
		Created:     time.Now().Unix(),
	}
	s.file.Users = append(s.file.Users, u)
	if err := s.save(); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *UserStore) Login(username, password string) (User, error) {
	for _, u := range s.file.Users {
		if strings.EqualFold(u.Username, username) {
			if subtle.ConstantTimeCompare([]byte(hashPassword(u.Salt, password)), []byte(u.PasswordHex)) == 1 {
				return u, nil
			}
			return User{}, fmt.Errorf("invalid credentials")
		}
	}
	return User{}, fmt.Errorf("unknown operator")
}

func (s *UserStore) Token(username string) string {
	exp := time.Now().Add(12 * time.Hour).Unix()
	msg := fmt.Sprintf("%s.%d", username, exp)
	mac := hmac.New(sha256.New, []byte(s.file.Secret))
	mac.Write([]byte(msg))
	sig := hexFromBytes(mac.Sum(nil))
	return msg + "." + sig
}

func (s *UserStore) Validate(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	msg := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(s.file.Secret))
	mac.Write([]byte([]byte(msg)))
	if subtle.ConstantTimeCompare([]byte(hexFromBytes(mac.Sum(nil))), []byte(parts[2])) != 1 {
		return "", false
	}
	var exp int64
	if _, err := fmt.Sscanf(parts[1], "%d", &exp); err != nil {
		return "", false
	}
	if time.Now().Unix() > exp {
		return "", false
	}
	for _, u := range s.file.Users {
		if strings.EqualFold(u.Username, parts[0]) {
			return u.Username, true
		}
	}
	return "", false
}

const sessionCookie = "pry_session"

var reUsername = regexp.MustCompile(`^[a-zA-Z0-9]{2,32}$`)
var rePassword = regexp.MustCompile(`^[a-zA-Z0-9]{5,64}$`)

func validUsername(u string) error {
	if !reUsername.MatchString(u) {
		return fmt.Errorf("username must be 2-32 characters, letters/digits only (no special characters)")
	}
	return nil
}

func validPassword(p string) error {
	if len(p) < 5 {
		return fmt.Errorf("password must be at least 5 characters")
	}
	if !rePassword.MatchString(p) {
		return fmt.Errorf("password must be letters/digits only, at least 5 characters (no special characters)")
	}
	return nil
}

type captchaStore struct {
	mu    sync.Mutex
	items map[string]captchaRec
}

type captchaRec struct {
	answer string
	expiry int64
}

func newCaptchaStore() *captchaStore {
	return &captchaStore{items: map[string]captchaRec{}}
}

func (c *captchaStore) issue() (token, question string) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", ""
	}
	a := 2 + int(buf[0])%8
	b := 1 + int(buf[1])%9
	sub := int(buf[2])%2 == 0
	if sub && b > a {
		a, b = b, a
	}
	ans := a + b
	op := "+"
	if sub {
		ans = a - b
		op = "-"
	}
	token = hexFromBytes(buf)
	question = fmt.Sprintf("%d %s %d = ?", a, op, b)
	c.mu.Lock()
	now := time.Now()
	for k, v := range c.items {
		if v.expiry < now.Unix() {
			delete(c.items, k)
		}
	}
	c.items[token] = captchaRec{answer: strconv.Itoa(ans), expiry: now.Add(5 * time.Minute).Unix()}
	c.mu.Unlock()
	return token, question
}

func (c *captchaStore) check(token, answer string) bool {
	c.mu.Lock()
	rec, ok := c.items[token]
	if ok {
		delete(c.items, token)
	}
	c.mu.Unlock()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(answer)), []byte(rec.answer)) == 1
}

var captcha = newCaptchaStore()

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			http.Error(w, "auth disabled", http.StatusServiceUnavailable)
			return
		}
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			s.writeAuthError(w, "not authenticated")
			return
		}
		if _, ok := s.auth.Validate(cookie.Value); !ok {
			s.writeAuthError(w, "invalid or expired session")
			return
		}
		next(w, r)
	}
}

func (s *Server) writeAuthError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg, "auth": true})
}

func (s *Server) handleAuthCaptcha(w http.ResponseWriter, r *http.Request) {
	token, question := captcha.issue()
	if token == "" {
		http.Error(w, "could not generate challenge", http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, map[string]string{"token": token, "question": question})
}

func (s *Server) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
		Confirm  string `json:"password_confirm"`
		Captcha  string `json:"captcha"`
		Answer   string `json:"answer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !captcha.check(req.Captcha, req.Answer) {
		s.writeAuthError409(w, http.StatusBadRequest, "human verification failed, please solve the challenge")
		return
	}
	if err := validUsername(req.Username); err != nil {
		s.writeAuthError409(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validPassword(req.Password); err != nil {
		s.writeAuthError409(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Confirm != req.Password {
		s.writeAuthError409(w, http.StatusBadRequest, "the two password fields do not match")
		return
	}
	u, err := s.auth.Register(req.Username, req.Email, req.Password)
	if err != nil {
		status := http.StatusConflict
		msg := err.Error()
		if strings.Contains(msg, "required") {
			status = http.StatusBadRequest
		}
		s.writeAuthError409(w, status, msg)
		return
	}
	s.setSession(w, u.Username)
	s.writeJSON(w, map[string]any{"ok": true, "username": u.Username, "first": len(s.auth.file.Users) == 1})
}

func (s *Server) writeAuthError409(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg, "auth": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Captcha  string `json:"captcha"`
		Answer   string `json:"answer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !captcha.check(req.Captcha, req.Answer) {
		s.writeAuthError409(w, http.StatusBadRequest, "human verification failed, please solve the challenge")
		return
	}
	u, err := s.auth.Login(req.Username, req.Password)
	if err != nil {
		s.writeAuthError409(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.setSession(w, u.Username)
	s.writeJSON(w, map[string]any{"ok": true, "username": u.Username})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	s.writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || s.auth == nil {
		s.writeAuthError(w, "not authenticated")
		return
	}
	name, ok := s.auth.Validate(cookie.Value)
	if !ok {
		s.writeAuthError(w, "invalid or expired session")
		return
	}
	s.writeJSON(w, map[string]any{"username": name})
}

func (s *Server) setSession(w http.ResponseWriter, username string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    s.auth.Token(username),
		Path:     "/",
		MaxAge:   12 * 3600,
		HttpOnly: true,
	})
}
