package resources

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProcNet writes a minimal /proc/net file set under a temp dir.
// Entries map a file name ("tcp", "tcp6", "udp", "udp6") to its
// post-header body. A real header line is prepended so scan() can skip it.
func fakeProcNet(t *testing.T, entries map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

	for name, body := range entries {
		err := os.WriteFile(filepath.Join(dir, name), []byte(header+body), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func newPort(t *testing.T, dir, protocol string, port int, desired string) *Port {
	t.Helper()

	return &Port{
		id:       "test",
		port:     port,
		protocol: protocol,
		desired:  desired,
		procNet:  dir,
	}
}

func TestPort_Check(t *testing.T) {
	const (
		tcpListen      = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
		tcpEstablished = "   0: 00000000:0016 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
		tcpOtherPort   = "   0: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
		tcp6Listen     = "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
		udpBound       = "   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
	)

	tests := []struct {
		name      string
		protocol  string
		port      int
		desired   string
		entries   map[string]string
		wantDrift bool
	}{
		{
			name:     "tcp listening matches desired listening",
			protocol: "tcp", port: 22, desired: "listening",
			entries: map[string]string{"tcp": tcpListen},
		},
		{
			name:     "tcp not listening is drift for desired listening",
			protocol: "tcp", port: 22, desired: "listening",
			entries:   map[string]string{"tcp": ""},
			wantDrift: true,
		},
		{
			name:     "tcp not listening matches desired closed",
			protocol: "tcp", port: 22, desired: "closed",
			entries: map[string]string{"tcp": ""},
		},
		{
			name:     "tcp established state is not listening",
			protocol: "tcp", port: 22, desired: "closed",
			entries: map[string]string{"tcp": tcpEstablished},
		},
		{
			name:     "tcp listening on a different port is not ours",
			protocol: "tcp", port: 22, desired: "closed",
			entries: map[string]string{"tcp": tcpOtherPort},
		},
		{
			name:     "tcp6 listening counts",
			protocol: "tcp", port: 22, desired: "listening",
			entries: map[string]string{"tcp": "", "tcp6": tcp6Listen},
		},
		{
			name:     "udp bound counts as listening",
			protocol: "udp", port: 53, desired: "listening",
			entries: map[string]string{"udp": udpBound},
		},
		{
			name:     "udp unbound is drift for desired listening",
			protocol: "udp", port: 53, desired: "listening",
			entries:   map[string]string{"udp": ""},
			wantDrift: true,
		},
		{
			name:     "tcp listening is drift for desired closed",
			protocol: "tcp", port: 22, desired: "closed",
			entries:   map[string]string{"tcp": tcpListen},
			wantDrift: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPort(t, fakeProcNet(t, tt.entries), tt.protocol, tt.port, tt.desired)

			d, err := p.Check()
			if err != nil {
				t.Fatalf("Check: %v", err)
			}

			if d.Drifted() != tt.wantDrift {
				t.Fatalf("Drifted = %v, want %v (drift=%+v)", d.Drifted(), tt.wantDrift, d)
			}

			if tt.wantDrift && d.Resource != "test" {
				t.Errorf("Drift.Resource = %q, want %q", d.Resource, "test")
			}
		})
	}
}

func TestPort_Check_MissingProcFile(t *testing.T) {
	p := newPort(t, t.TempDir(), "tcp", 22, "listening")

	_, err := p.Check()
	if err == nil {
		t.Fatal("expected error for missing /proc/net/tcp")
	}
}

func TestPort_Revert_Unsupported(t *testing.T) {
	p := &Port{id: "test", port: 22, protocol: "tcp", desired: "listening"}

	err := p.Revert()
	if err == nil {
		t.Fatal("expected error from unsupported revert")
	}

	if !strings.Contains(err.Error(), "not supported") {
		t.Errorf("error %q should mention not supported", err)
	}
}
