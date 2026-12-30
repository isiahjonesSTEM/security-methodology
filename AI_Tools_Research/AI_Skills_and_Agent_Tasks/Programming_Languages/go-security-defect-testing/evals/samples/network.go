// Connections, certificates, keys and secrets.
package samples

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

//go:embed plant.key // EXPECT GO-SEC-04
var embedded []byte

const apiKey = "f3Q9zL2mX7vB4nT8" // EXPECT GO-SEC-01

func noLimit(url string) (*http.Response, error) {
	return http.Get(url) // EXPECT GO-NET-01
}

func dial(addr string) (net.Conn, error) {
	return net.Dial("tcp", addr) // EXPECT GO-NET-02
}

func greeting(c net.Conn) (string, error) {
	return bufio.NewReader(c).ReadString('\n') // EXPECT GO-NET-03
}

func listen() (net.Listener, error) {
	return net.Listen("tcp", ":502") // EXPECT GO-NET-04
}

func serveAll(l net.Listener) {
	for {
		c, err := l.Accept() // EXPECT GO-NET-11
		if err != nil {      // EXPECT GO-NET-05
			continue
		}
		go greet(c)
	}
}

func greet(c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			log.Println("stopped:", r)
		}
	}()
	fmt.Fprintln(c, "hello")
	c.Close()
}

func message(c net.Conn) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint32(head)) // EXPECT GO-NET-06
	_, err := io.ReadFull(c, b)
	return b, err
}

func connect(open func() (net.Conn, error)) net.Conn {
	for {
		c, err := net.DialTimeout("tcp", "plc.plant.example:102", time.Second)
		if err != nil { // EXPECT GO-NET-08
			continue
		}
		return c
	}
}

func trusted(c *net.UDPConn, server string) ([]byte, error) {
	buf := make([]byte, 1500)
	n, from, err := c.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	if from.String() != server { // EXPECT GO-NET-09
		return nil, errors.New("not the server")
	}
	return buf[:n], nil
}

func console() (net.Conn, error) {
	return net.DialTimeout("tcp", "plc.plant.example:23", time.Second) // EXPECT GO-NET-10
}

func rpc() grpc.DialOption {
	return grpc.WithTransportCredentials(insecure.NewCredentials()) // EXPECT GO-NET-12
}

func rpcServer() *grpc.Server {
	return grpc.NewServer() // EXPECT GO-NET-13
}

func where(host string, port int) string {
	return fmt.Sprintf("%s:%d", host, port) // EXPECT GO-NET-15
}

func anyCertificate() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} // EXPECT GO-TLS-01
}

func oldVersion() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10} // EXPECT GO-TLS-02
}

func alwaysYes() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection:   func(tls.ConnectionState) error { return nil }, // EXPECT GO-TLS-03
	}
}

func weakSuite() *tls.Config {
	return &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}} // EXPECT GO-TLS-04
}

func anyHost() ssh.HostKeyCallback {
	return ssh.InsecureIgnoreHostKey() // EXPECT GO-TLS-05
}

func asked() *tls.Config {
	return &tls.Config{ClientAuth: tls.RequireAnyClientCert} // EXPECT GO-TLS-06
}

func keyLog(w io.Writer) *tls.Config {
	return &tls.Config{KeyLogWriter: w} // EXPECT GO-TLS-07
}

func own() (tls.Certificate, error) {
	return tls.LoadX509KeyPair("/etc/plant/a.crt", "/etc/plant/a.key") // EXPECT GO-TLS-08
}

func checkPeer(c *x509.Certificate, roots *x509.CertPool) error {
	_, err := c.Verify(x509.VerifyOptions{Roots: roots}) // EXPECT GO-TLS-09
	return err
}

func resumed(check func([][]byte, [][]*x509.Certificate) error) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: check} // EXPECT GO-TLS-10
}

func tokenHash(token string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(token))) // EXPECT GO-CRY-01
}

func oldCipher(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key) // EXPECT GO-CRY-02
}

func blocks(b cipher.Block, data []byte) []byte {
	out := make([]byte, len(data))
	for i := 0; i+16 <= len(data); i += 16 {
		b.Encrypt(out[i:], data[i:]) // EXPECT GO-CRY-03
	}
	return out
}

func newPassword() string {
	return fmt.Sprintf("%08d", mrand.Intn(100000000)) // EXPECT GO-CRY-04
}

func seal(g cipher.AEAD, data []byte) []byte {
	return g.Seal(nil, make([]byte, 12), data, nil) // EXPECT GO-CRY-05
}

func stream(key, iv, data []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCTR(b, iv).XORKeyStream(out, data) // EXPECT GO-CRY-06
	return out, nil
}

func storePassword(password string) [32]byte {
	return sha256.Sum256([]byte(password)) // EXPECT GO-CRY-07
}

func shortKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024) // EXPECT GO-CRY-08
}

func newKey() []byte {
	k := make([]byte, 32)
	rand.Read(k) // EXPECT GO-CRY-09
	return k
}

func forPartner(pub *rsa.PublicKey, data []byte) ([]byte, error) {
	return rsa.EncryptPKCS1v15(rand.Reader, pub, data) // EXPECT GO-CRY-10
}

func signedBy(secret, data []byte) uint32 {
	return crc32.ChecksumIEEE(append(secret, data...)) // EXPECT GO-CRY-11
}

func derive(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 1000, 32, sha256.New) // EXPECT GO-CRY-12
}

func register(w http.ResponseWriter, r *http.Request) {
	h, err := bcrypt.GenerateFromPassword([]byte(r.FormValue("password")), 12) // EXPECT GO-CRY-13
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Length", fmt.Sprint(cap(h)))
}

func tell(user, password string) {
	log.Printf("login of %s with %s", user, password) // EXPECT GO-SEC-02
}

func withKey(token string) string {
	return fmt.Sprintf("https://api.plant.example/state?token=%s", token) // EXPECT GO-SEC-03
}

func environment() {
	log.Println(os.Environ()) // EXPECT GO-SEC-06
}

type LoginResponse struct {
	Name     string `json:"name"`
	Password string `json:"password"` // EXPECT GO-SEC-07
}

func trace() {
	println("got here") // EXPECT GO-LOG-01
}

func inside(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "%s", debug.Stack()) // EXPECT GO-LOG-04
}
