// Paths, archives, settings on disk, and other programs.
package samples

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 10 * time.Second}

func report(r *http.Request) ([]byte, error) {
	return os.ReadFile("/srv/reports/" + r.URL.Query().Get("name")) // EXPECT GO-FIL-01
}

func unpack(z *zip.Reader, dir string) error {
	for _, f := range z.File {
		if err := unpackOne(f, filepath.Join(dir, f.Name)); err != nil {
			return err
		}
	}
	return nil
}

func unpackOne(f *zip.File, target string) (err error) {
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // EXPECT GO-FIL-02
	if err != nil {
		return err
	}
	defer func() {
		if e := out.Close(); err == nil {
			err = e
		}
	}()
	_, err = io.Copy(out, in) // EXPECT GO-FIL-03
	return err
}

func folders(r *http.Request) error {
	z, err := zip.OpenReader("/srv/in/upload.zip")
	if err != nil {
		return err
	}
	defer z.Close()
	for _, f := range z.File {
		if err := os.MkdirAll("/srv/out/"+f.Name, 0o750); err != nil { // EXPECT GO-FIL-02
			return err
		}
	}
	return nil
}

func inflate(r *http.Request) ([]byte, error) {
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(z) // EXPECT GO-FIL-03
}

func scratchFile(data []byte) error {
	return os.WriteFile("/tmp/plant-export.txt", data, 0o600) // EXPECT GO-FIL-04
}

func open(dir string) error { return os.MkdirAll(dir, 0o777) } // EXPECT GO-FIL-05

func rights(p string) error { return os.Chmod(p, 640) } // EXPECT GO-FIL-06

func within(root, name string) (*os.File, error) {
	p := filepath.Join(root, name)
	if !strings.HasPrefix(p, root) { // EXPECT GO-FIL-07
		return nil, os.ErrPermission
	}
	return os.Open(p)
}

func once(p string) error {
	if _, err := os.Stat(p); os.IsNotExist(err) {
		return os.WriteFile(p, []byte("first"), 0o600) // EXPECT GO-FIL-08
	}
	return nil
}

func saveConfig(dir string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, "config.yaml"), data, 0o600) // EXPECT GO-FIL-09
}

func newest() ([]byte, error) {
	resp, err := client.Get("https://updates.plant.example/list")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body) // EXPECT GO-FIL-10
}

func forget(r *http.Request) error {
	return os.RemoveAll("/srv/jobs/" + r.FormValue("job")) // EXPECT GO-FIL-11
}

func everything() http.Handler { return http.FileServer(http.Dir("/")) } // EXPECT GO-FIL-12

func upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	in, head, err := r.FormFile("file")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer in.Close()
	out, err := os.Create("/srv/in/" + head.Filename) // EXPECT GO-FIL-13
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if _, err := io.Copy(out, in); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
	}
	if err := out.Close(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func shorter(p, text string) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600) // EXPECT GO-FIL-14
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func slash(dir string) ([]byte, error) { return os.ReadFile(path.Join(dir, "a.txt")) } // EXPECT GO-FIL-15

func ping(r *http.Request) ([]byte, error) {
	return exec.CommandContext(r.Context(), "sh", "-c", "ping -c1 "+r.FormValue("host")).Output() // EXPECT GO-CMD-01
}

func tool(r *http.Request) ([]byte, error) {
	return exec.CommandContext(r.Context(), r.FormValue("tool")).Output() // EXPECT GO-CMD-02
}

func resolve(r *http.Request) ([]byte, error) {
	return exec.CommandContext(r.Context(), "/usr/bin/host", r.FormValue("host")).Output() // EXPECT GO-CMD-03
}

func restartUnit(name string) error {
	// runs as root in the gateway
	return exec.Command("systemctl", "restart", name).Run() // EXPECT GO-CMD-04 GO-CMD-05
}

func ignored() {
	exec.Command("/usr/bin/sync").Run() // EXPECT GO-CMD-06
}

func dump(password string) error {
	return exec.Command("/usr/bin/mysqldump", "-u", "backup", "-p"+password).Run() // EXPECT GO-CMD-07
}

func readLate() (string, error) {
	c := exec.Command("/usr/bin/journalctl")
	out, err := c.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := c.Start(); err != nil {
		return "", err
	}
	if err := c.Wait(); err != nil { // EXPECT GO-CMD-08
		return "", err
	}
	b, err := bufio.NewReader(out).ReadString('\n')
	return b, err
}

func fire(args ...string) error {
	c := exec.Command("/opt/plant/export", args...)
	return c.Start() // EXPECT GO-CMD-09
}

func setPath(r *http.Request) error {
	return os.Setenv("REPORTS", r.FormValue("dir")) // EXPECT GO-CMD-10
}

var _ = fmt.Sprint
