package web

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/acmedns"
	"github.com/go-acme/lego/v4/registration"
	"github.com/nrdcg/goacmedns"
	"github.com/nrdcg/goacmedns/storage"
)

type acmeState struct {
	Email      string                 `json:"email"`
	Domain     string                 `json:"domain"`
	APIBase    string                 `json:"api_base"`
	AccountKey string                 `json:"account_key"`
	Account    goacmedns.Account      `json:"account"`
	Registered *registration.Resource `json:"registered,omitempty"`
	CNAME      string                 `json:"cname"`
}

type acmeUser struct {
	email string
	key   crypto.Signer
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

var acmeMu sync.Mutex

func (s *Server) acmeFile() string { return "/app/data/acme-dns.json" }
func (s *Server) loadAcme() (acmeState, error) {
	b, e := os.ReadFile(s.acmeFile())
	if e != nil {
		return acmeState{}, e
	}
	var x acmeState
	e = json.Unmarshal(b, &x)
	return x, e
}
func (s *Server) saveAcme(x acmeState) error {
	if e := os.MkdirAll(filepath.Dir(s.acmeFile()), 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(x, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(s.acmeFile(), b, 0600)
}

func (s *Server) handleAcme(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		x, e := s.loadAcme()
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"configured": e == nil, "domain": x.Domain, "cname": x.CNAME, "email": x.Email})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var in struct{ Action, Email, Domain, APIBase string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON 格式错误"})
		return
	}
	acmeMu.Lock()
	defer acmeMu.Unlock()
	if in.Action == "register" {
		if in.APIBase == "" {
			in.APIBase = "https://auth.acme-dns.io"
		}
		client, e := goacmedns.NewClient(in.APIBase)
		if e != nil {
			writeJSON(w, 400, map[string]string{"error": e.Error()})
			return
		}
		a, e := client.RegisterAccount(context.Background(), nil)
		if e != nil {
			writeJSON(w, 502, map[string]string{"error": "acme-dns 注册失败: " + e.Error()})
			return
		}
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		kder, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		x := acmeState{Email: strings.TrimSpace(in.Email), Domain: strings.ToLower(strings.TrimSpace(in.Domain)), APIBase: in.APIBase, Account: a, AccountKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})), CNAME: a.FullDomain + "."}
		if e = s.saveAcme(x); e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"registered": true, "cname": x.CNAME, "challenge_record": "_acme-challenge." + x.Domain})
		return
	}
	if in.Action == "issue" {
		x, e := s.loadAcme()
		if e != nil {
			writeJSON(w, 400, map[string]string{"error": "请先注册 acme-dns"})
			return
		}
		if x.Domain == "" {
			writeJSON(w, 400, map[string]string{"error": "缺少域名"})
			return
		}
		cert, key, reg, e := issueAcme(x)
		if e != nil {
			writeJSON(w, 502, map[string]string{"error": e.Error()})
			return
		}
		if reg != nil {
			x.Registered = reg
			_ = s.saveAcme(x)
		}
		if e = os.MkdirAll("/app/data/tls", 0700); e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		if e = os.WriteFile("/app/data/tls/fullchain.pem", cert, 0600); e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		if e = os.WriteFile("/app/data/tls/privkey.pem", key, 0600); e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		s.mu.Lock()
		s.cfg.TLSEnabled = true
		s.cfg.TLSListen = "0.0.0.0:18443"
		s.cfg.TLSCertFile = "/app/data/tls/fullchain.pem"
		s.cfg.TLSKeyFile = "/app/data/tls/privkey.pem"
		e = s.cfg.Save()
		s.mu.Unlock()
		if e != nil {
			writeJSON(w, 500, map[string]string{"error": e.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"issued": "true", "message": "证书已申请并保存；重启程序后 HTTPS 生效"})
		return
	}
	writeJSON(w, 400, map[string]string{"error": "未知 action"})
}

func (s *Server) StartACMERenewal() {
	go func() {
		t := time.NewTicker(12 * time.Hour)
		defer t.Stop()
		for range t.C {
			s.renewACMEIfNeeded()
		}
	}()
}

func (s *Server) renewACMEIfNeeded() {
	acmeMu.Lock()
	defer acmeMu.Unlock()
	x, err := s.loadAcme()
	if err != nil || x.Domain == "" {
		return
	}
	certPath, keyPath := "/app/data/tls/fullchain.pem", "/app/data/tls/privkey.pem"
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || time.Until(leaf.NotAfter) > 30*24*time.Hour {
		return
	}
	cert, key, reg, err := issueAcme(x)
	if err != nil {
		log.Printf("[ACME] 自动续期失败: %v", err)
		return
	}
	if reg != nil {
		x.Registered = reg
		_ = s.saveAcme(x)
	}
	if err = os.WriteFile(certPath, cert, 0600); err != nil {
		log.Printf("[ACME] 保存续期证书失败: %v", err)
		return
	}
	if err = os.WriteFile(keyPath, key, 0600); err != nil {
		log.Printf("[ACME] 保存续期私钥失败: %v", err)
		return
	}
	log.Printf("[ACME] 证书已自动续期: %s", x.Domain)
}

func issueAcme(x acmeState) ([]byte, []byte, *registration.Resource, error) {
	block, _ := pem.Decode([]byte(x.AccountKey))
	if block == nil {
		return nil, nil, nil, errors.New("acme 账户私钥无效")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, nil, errors.New("acme 账户私钥类型错误")
	}
	user := &acmeUser{email: x.Email, key: signer, reg: x.Registered}
	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	if user.reg == nil {
		user.reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, nil, err
		}
	}
	storePath := "/app/data/acme-dns-accounts.json"
	store := storage.NewFile(storePath, 0600)
	if err = store.Put(context.Background(), x.Domain, x.Account); err != nil {
		return nil, nil, nil, err
	}
	if err = store.Save(context.Background()); err != nil {
		return nil, nil, nil, err
	}
	provider, err := acmedns.NewDNSProviderConfig(&acmedns.Config{APIBase: x.APIBase, StoragePath: storePath})
	if err != nil {
		return nil, nil, nil, err
	}
	if err = client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, nil, nil, err
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{x.Domain}, Bundle: true})
	if err != nil {
		return nil, nil, nil, err
	}
	return res.Certificate, res.PrivateKey, user.reg, nil
}
