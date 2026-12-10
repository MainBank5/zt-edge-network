package tunnels

import (
	"context"
	"io"
	"log/slog"

	"github.com/MainBank5/zt-edge-network/internal/shared/mux"
	"github.com/MainBank5/zt-edge-network/internal/shared/pki"
)

// Server turns authenticated transport sessions into registered tunnels. The tunnel
// identity comes ONLY from the verified client certificate; there is no message an
// agent can send to claim a different one.
type Server struct {
	Listener *mux.Listener
	Registry *Registry
	Log      *slog.Logger
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return s.Log
}

func (s *Server) Serve(ctx context.Context) error {
	return s.Listener.Serve(ctx, func(sess mux.Session) {
		id, err := pki.TunnelIDFromCert(sess.Peer())
		if err != nil {
			s.log().Warn("tunnel refused: certificate has no valid tunnel identity", "remote", sess.RemoteAddr(), "err", err)
			sess.Close()
			return
		}
		if err := s.Registry.Register(id, sess); err != nil {
			s.log().Warn("tunnel refused", "tunnel_id", id, "remote", sess.RemoteAddr(), "err", err)
			sess.Close()
			return
		}
		s.log().Info("tunnel connected", "tunnel_id", id, "remote", sess.RemoteAddr())
	})
}
