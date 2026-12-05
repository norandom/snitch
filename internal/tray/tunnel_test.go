// tunnel_test.go: the tray under the transport rule of ask.From (7.6, the operator's ruling of
// 2026-12-05): allowed transport posts nothing and leaves an open or waiting question as it
// was; blocked transport asks like any connection.
package tray

import (
	"testing"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/client"
)

// transport is ev's connection labelled as a tunnel daemon's transport.
func transport(verdict string) client.EventLine {
	e := ev(verdict)
	e.Event.Tunnel = api.TunnelTransport
	return e
}

func TestTunnelAllowedTransportPostsNothing(t *testing.T) {
	s := script(t, true, writerCaps)
	if s.do(transport("allow-monitor")); len(s.posts) != 0 || s.m.askToken != 0 || s.m.queue.Stats().Waiting != 0 {
		t.Fatalf("allowed transport: posts %+v, askToken %d, waiting %d; want nothing", s.posts, s.m.askToken, s.m.queue.Stats().Waiting)
	}
	n := s.do(transport("deny-default")).question()
	has(t, n.Body, "The connection was blocked: no rule allows it.")
}

func TestTunnelTransportLeavesAnOpenQuestionAsItWas(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(ev("allow-monitor"), 5)
	open, _ := s.m.queue.Open()
	s.do(transport("allow-monitor"))
	if again, ok := s.m.queue.Open(); len(s.posts)+len(s.retracts)+len(s.sends) != 0 || s.m.openNote != 5 || !ok || again.Key != open.Key {
		t.Fatalf("transport for the open question's row: posts %+v retracts %+v openNote %d; want the question left open", s.posts, s.retracts, s.m.openNote)
	}
	if s.do(Pressed{NoteID: 5, Action: "allow"}); len(s.sends) != 1 || s.sends[0].Req.Type != "rule.add" {
		t.Fatalf("allow on the open question: sends %+v, want its rule.add", s.sends)
	}
}
