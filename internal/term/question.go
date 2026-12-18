// The terminal owns input and restoration. Only key presses (never pastes or
// repeats) reach the question, and only its cleaned view reaches Bubble Tea.
package term

import (
	tea "charm.land/bubbletea/v2"
	"context"
	"io"
)

type Question interface {
	Render() string
	Press(string)
	Receive(any)
	Finished() bool
}

type questionWindow struct {
	Question
	ctx   context.Context
	inbox <-chan any
}

func ShowQuestion(ctx context.Context, q Question, in <-chan any, input io.Reader, output io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := tea.NewProgram(questionWindow{q, ctx, in}, programOptions(ctx, Config{Input: input, Output: output})...)
	_, err := p.Run()
	return err
}

func (w questionWindow) Init() tea.Cmd { return waitInboxCmd(w.ctx, w.inbox) }
func (w questionWindow) View() tea.View {
	v := tea.NewView(w.Render())
	v.AltScreen = true
	v.WindowTitle = "snitch"
	return v
}
func (w questionWindow) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch v := msg.(type) {
	case tea.KeyPressMsg:
		if !v.IsRepeat {
			key := v.String()
			if v.Text == "X" || v.Text == "O" {
				key = v.Text
			}
			w.Press(key)
		}
	case inboxBatchMsg:
		for _, m := range v.msgs {
			w.Receive(m)
			if w.Finished() {
				break
			}
		}
		cmd = w.Init()
	}
	if w.Finished() {
		return w, tea.Quit
	}
	return w, cmd
}
