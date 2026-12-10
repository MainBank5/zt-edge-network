// Package tunnels tracks the live agent sessions connected to this edge.
package tunnels

import (
	"errors"
	"sync"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
)

// MaxSessionsPerTunnel bounds how many connections one tunnel identity may hold, so a
// compromised or buggy agent cannot exhaust the edge's memory and file descriptors.
const MaxSessionsPerTunnel = 8

var ErrTooManySessions = errors.New("tunnels: too many sessions for this tunnel")

type Registry struct {
	mu       sync.Mutex
	sessions map[string][]mux.Session
	next     map[string]int // round-robin cursor per tunnel
}

func NewRegistry() *Registry {
	return &Registry{sessions: map[string][]mux.Session{}, next: map[string]int{}}
}

// Register adds a session and removes it automatically when it ends.
func (r *Registry) Register(id string, s mux.Session) error {
	r.mu.Lock()
	if len(r.sessions[id]) >= MaxSessionsPerTunnel {
		r.mu.Unlock()
		return ErrTooManySessions
	}
	r.sessions[id] = append(r.sessions[id], s)
	r.mu.Unlock()
	go func() {
		<-s.Done()
		r.remove(id, s)
	}()
	return nil
}

func (r *Registry) remove(id string, s mux.Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sessions[id]
	for i, x := range list {
		if x == s {
			list = append(list[:i:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(r.sessions, id)
		delete(r.next, id)
		return
	}
	r.sessions[id] = list
}

// Pick returns a live session for the tunnel, round-robin. (Least-connections is the
// obvious upgrade once streams are counted.)
func (r *Registry) Pick(id string) (mux.Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sessions[id]
	for tries := 0; tries < len(list); tries++ {
		i := r.next[id] % len(list)
		r.next[id] = i + 1
		s := list[i]
		select {
		case <-s.Done():
			continue
		default:
			return s, true
		}
	}
	return nil, false
}

func (r *Registry) Count(id string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions[id])
}

func (r *Registry) Total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.sessions {
		n += len(l)
	}
	return n
}

// Revoke drops every session for a tunnel immediately and returns how many were closed.
func (r *Registry) Revoke(id string) int {
	r.mu.Lock()
	list := r.sessions[id]
	delete(r.sessions, id)
	delete(r.next, id)
	r.mu.Unlock()
	for _, s := range list {
		s.Close()
	}
	return len(list)
}
