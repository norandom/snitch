// ask always reads the facts itself. The watcher supplies only a lookup key.
// A single client session binds version negotiation to the eventual write.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/conf"
)

type askFlags struct {
	path  string
	key   *ask.Key
	ascii bool
	peer  func(net.Conn) (uint32, bool)
}

func questionKey(k ask.Key) string {
	b, _ := json.Marshal(k)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseAskFlags(args []string) (askFlags, error) {
	f := askFlags{path: defaultAPI, peer: peerCreds}
	bad := errors.New("usage: snitch ask [-api PATH] [-key KEY]")
	for len(args) > 0 {
		if len(args) < 2 || args[1] == "" {
			return f, bad
		}
		switch args[0] {
		case "-api", "--api":
			f.path = args[1]
		case "-key", "--key":
			b, err := base64.RawURLEncoding.DecodeString(args[1])
			var k ask.Key
			if err != nil || json.Unmarshal(b, &k) != nil || k.Dest == "" || questionKey(k) != args[1] {
				return f, bad
			}
			f.key = &k
		default:
			return f, bad
		}
		args = args[2:]
	}
	return f, nil
}

func runAsk(args []string, in io.Reader, out, stderr io.Writer) int {
	f, err := parseAskFlags(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	cfg, err := loadTUIConfig(tuiFlags{})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	for _, key := range []conf.QuestionKey{conf.KeyTemporary, conf.KeyCharset} {
		if err = cfg.Problem(key); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return exitUsage
		}
	}
	f.ascii = cfg.Charset == conf.CharsetASCII
	role := roleAtStart(trayConfig{operatorFile: defaultOperator, stat: os.Stat, read: os.ReadFile, stderr: io.Discard})
	return startAsk(context.Background(), f, role, cfg.Temporary, in, out, stderr)
}
