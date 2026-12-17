package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
)

// Store holds every account (profile) and which one is in use.
type Store struct {
	Active   string            `json:"active"`
	Profiles map[string]Config `json:"profiles"`

	mu   sync.RWMutex
	path string
}

func load(path string) (*Store, error) {
	s := &Store{path: path, Profiles: map[string]Config{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(raw, s)
}

// current is read for every new connection, so changes apply without a restart.
func (s *Store) current() (Config, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.Profiles[s.Active]
	return c, ok
}

// update changes the store under lock and saves it.
func (s *Store) update(change func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := change(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", raw, 0600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

var errNoProfile = errors.New("no such profile")

func (s *Store) serveAPI(addr, token string) error {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, err error) {
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		json.NewEncoder(w).Encode(s)
	})
	mux.HandleFunc("PUT /profiles/{name}", func(w http.ResponseWriter, r *http.Request) {
		c := Config{Fragment: true}
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			reply(w, err)
			return
		}
		reply(w, s.update(func() error {
			s.Profiles[r.PathValue("name")] = c
			if s.Active == "" {
				s.Active = r.PathValue("name")
			}
			return nil
		}))
	})
	mux.HandleFunc("DELETE /profiles/{name}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.update(func() error {
			name := r.PathValue("name")
			delete(s.Profiles, name)
			if s.Active == name {
				s.Active = ""
			}
			return nil
		}))
	})
	mux.HandleFunc("POST /active/{name}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.update(func() error {
			if _, ok := s.Profiles[r.PathValue("name")]; !ok {
				return errNoProfile
			}
			s.Active = r.PathValue("name")
			return nil
		}))
	})
	// POST /accounts {"api_token"}: the accounts a token can use, so account_id need not be typed.
	mux.HandleFunc("POST /accounts", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			APIToken string `json:"api_token"` // used once, never saved
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.APIToken == "" {
			reply(w, errors.New("api_token is required"))
			return
		}
		list, err := listAccounts(in.APIToken)
		if err != nil {
			reply(w, err)
			return
		}
		json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("POST /deploy", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Profile   string `json:"profile"`
			AccountID string `json:"account_id"`
			APIToken  string `json:"api_token"` // used once, never saved
			// ScriptName (cf-xxxxxxxx) = update that Worker in place, keeping the profile's UUID.
			ScriptName string `json:"script_name"`
			// Optional Worker settings (ENV binding). Not saved in the profile: send them again on every update.
			PIPs []string `json:"pips"`
			FB   string   `json:"fb"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Profile == "" {
			reply(w, errors.New("profile and api_token are required (and account_id when the token can use several accounts)"))
			return
		}
		var oldUUID string
		if in.ScriptName != "" {
			s.mu.RLock()
			oldUUID = s.Profiles[in.Profile].UUID
			s.mu.RUnlock()
		}
		res, err := deployWorkerWith(in.AccountID, in.APIToken, in.ScriptName, oldUUID, workerOptions{PIPs: in.PIPs, FB: in.FB})
		if err != nil {
			reply(w, err)
			return
		}
		reply(w, s.update(func() error {
			c, ok := s.Profiles[in.Profile]
			if !ok {
				c.Fragment = true
			}
			c.Host, c.UUID = res.Host, res.UUID
			s.Profiles[in.Profile] = c
			s.Active = in.Profile
			return nil
		}))
	})
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("API http://%s", l.Addr())
	return http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}
