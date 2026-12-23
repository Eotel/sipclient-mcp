package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sanntsu-corporation/sipclient-mcp/internal/testutil/loopback"
	"github.com/sanntsu-corporation/sipclient-mcp/internal/testutil/peer"
	"github.com/sanntsu-corporation/sipclient-mcp/internal/testutil/tlsca"
)

// A registrar that requires a certificate from its own CA accepts the daemon
// only when the policy's tls.client_cert pair reaches the outbound handshake.
func TestTLSRegisterPresentsThePolicyClientCertificate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and forks the daemon binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "sipclient-mcpd")
	build := exec.Command("go", "build", "-o", bin,
		"github.com/sanntsu-corporation/sipclient-mcp/cmd/sipclient-mcpd")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build daemon: %v\n%s", err, out)
	}

	ca, err := tlsca.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	caPath, err := ca.WriteCAPEM(dir)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := ca.IssueLeaf(tlsca.LeafOptions{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := ca.IssueLeaf(tlsca.LeafOptions{DNSNames: []string{"ua.example"}})
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := writeKeyPair(t, dir, clientCert)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Certificate())

	registrar := peer.Start(t, peer.Config{
		Addr: "127.0.0.1:0", AuthUser: "alice", AuthPass: "s3cr3t",
		TLSCert: &serverCert, TLSClientCAs: clientCAs,
	})
	if anonymous, err := tls.Dial("tcp", registrar.TLSAddr(), &tls.Config{InsecureSkipVerify: true}); err == nil {
		_, err = anonymous.Read(make([]byte, 1))
		_ = anonymous.Close()
		if err == nil || !strings.Contains(err.Error(), "certificate required") {
			t.Fatalf("connection without a client certificate: %v; the registrar must refuse it", err)
		}
	}

	d := loopback.StartDaemonProcess(t, bin, map[string]any{"tls": map[string]any{
		"ca_bundle": caPath, "client_cert": certPath, "client_key": keyPath,
	}})
	env, err := d.CallTool("ua_create", map[string]any{
		"mode": "register", "transport": "tls", "registrar": "sip:" + registrar.TLSAddr(),
		"aor": "sip:alice@example", "auth_user": "alice", "auth_pass": "s3cr3t",
	})
	if err != nil || env["registered"] != true {
		t.Fatalf("ua_create = %v, %v; want registered", env, err)
	}
}

func writeKeyPair(t *testing.T, dir string, cert tls.Certificate) (certPath, keyPath string) {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		keyPath:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}
